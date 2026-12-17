"""Follow up an unattended run of the OIDF conformance suite's run-test-plan.py.

Reads the runner's output and, through the suite's API (the runner's own
conformance.py, which must be on PYTHONPATH):

  * prints the last log entries of every module that failed or did not run to
    completion, so a run in GitHub Actions shows why without opening the suite;
  * with --rotate-keys, runs oidcc-server-rotate-keys again in every plan that
    has it (the module always fails in the unattended run, because nothing
    rotates the key while it waits): it creates each module, waits until all of them have read the OP's
    current JWKS, rotates the Dynamic OP's signing key once with
    `pnpm run deploy --rotate-oidc-key`, waits ROTATION_SETTLE_SECONDS (60) for
    the new key to reach every Cloudflare location, then starts them. The suite
    compares the JWKS before and after the rotation (OIDC Core 1.0 §10.1.1). The
    modules that still failed get one more try with one more rotation.

  * with --runner-exit, decides whether the whole run passed: it passes when
    the runner passed, or when the runner ran every plan to its summary and the
    only modules that failed were oidcc-server-rotate-keys, which then passed
    after the rotation. Skipped and REVIEW modules do not fail the run; the
    runner counts the skips of modules a provider does not support as
    unexpected only because no expected-skips file is passed to it.

    python scripts/conformance-followup.py --log run.log [--rotate-keys] [--runner-exit N]

Needs CONFORMANCE_SERVER and CONFORMANCE_TOKEN, like run-test-plan.py.
"""
import argparse
import asyncio
import os
import re
import subprocess
import sys

from conformance import Conformance

ROTATE = 'oidcc-server-rotate-keys'
MODULE_ID = r'([A-Za-z0-9]{15})'


def failed_modules(log):
    """(name, id) of modules that ended FAILED or never ran to completion, in log order."""
    found = {}
    for line in log.splitlines():
        match = re.search(r'Test (?:\[[0-9:]+\] )?([a-z0-9-]+)\S* ' + MODULE_ID +
                          r' (?:FINISHED - result (?:FAILED|INTERRUPTED)|failed to run to completion)', line)
        if match:
            found.setdefault(match.group(2), match.group(1))
    return [(name, module_id) for module_id, name in found.items()]


def run_passed(log, runner_exit, rotation_passed):
    """Whether the run passed once the key rotation test was rerun (rotation_passed is None if it was not)."""
    if runner_exit == 0:
        return rotation_passed is not False
    plans = plan_ids(log)
    finished = len(re.findall(r'Overall totals: ran [0-9]+ test modules', log))
    if not plans or finished < len(plans):
        print('The runner stopped before it reported every plan ({} of {})'.format(finished, len(plans)))
        return False
    failed = failed_modules(log)
    others = sorted({name for name, _ in failed if name != ROTATE})
    if others:
        print('Modules that failed: ' + ', '.join(others))
        return False
    if any(name == ROTATE for name, _ in failed) and not rotation_passed:
        print(ROTATE + ' failed and was not rerun after a key rotation')
        return False
    return True


def plan_ids(log):
    return list(dict.fromkeys(re.findall(r'Created test plan, new id: ([A-Za-z0-9]+)', log)))


def summarize(entries, limit=12):
    """The entries that explain a failure: failures, warnings and the last few lines."""
    picked = [entry for entry in entries if entry.get('result') in ('FAILURE', 'WARNING')]
    tail = entries[-limit:]
    for entry in picked[:limit] + [entry for entry in tail if entry not in picked]:
        parts = [str(entry.get(key)) for key in ('src', 'result', 'msg') if entry.get(key)]
        for key in ('expected', 'actual', 'error', 'url', 'task', 'match', 'regexp'):
            if key in entry:
                parts.append('{}={}'.format(key, str(entry[key])[:300]))
        print('    ' + ' | '.join(parts))


async def print_failures(conformance, log, per_name=2):
    seen = {}
    for name, module_id in failed_modules(log):
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > per_name:
            continue
        print('::group::{} {}'.format(name, module_id))
        try:
            info = await conformance.get_module_info(module_id)
            print('  status={} result={}'.format(info.get('status'), info.get('result')))
            summarize(await conformance.get_test_log(module_id))
        except Exception as error:  # a missing log should not hide the others
            print('  could not read the log: {}'.format(error))
        print('::endgroup::')


# A Worker deploy reaches Cloudflare's locations one after another, and the
# suite reads the JWKS from a location other than the one the deploy checks,
# so the modules start only after this many seconds.
SETTLE_SECONDS = int(os.environ.get('ROTATION_SETTLE_SECONDS', '60'))
ATTEMPTS = 2


async def rotate_once(conformance, targets, root):
    """Create the module in each (plan, variant), rotate the key once, run them; return the targets that failed."""
    modules = []
    for plan_id, variant in targets:
        created = await conformance.create_test_from_plan_with_variant(plan_id, ROTATE, variant)
        modules.append((plan_id, variant, created['id']))
        print('{}: created {} {}'.format(plan_id, ROTATE, created['id']))
    for _, _, module_id in modules:
        await conformance.wait_for_state(module_id, ['CONFIGURED'])
    print('Rotating the Dynamic OP signing key')
    subprocess.run(['pnpm', 'run', 'deploy', '--rotate-oidc-key'], cwd=root, check=True)
    print('Waiting {} s for the new key to reach every Cloudflare location'.format(SETTLE_SECONDS))
    await asyncio.sleep(SETTLE_SECONDS)
    failed = []
    for plan_id, variant, module_id in modules:
        await conformance.start_test(module_id)
        await conformance.wait_for_state(module_id, ['FINISHED'])
        info = await conformance.get_module_info(module_id)
        result = info.get('result')
        print('{}: {} {} {}'.format(plan_id, ROTATE, module_id, result))
        if result not in ('PASSED', 'WARNING'):
            failed.append((plan_id, variant))
            summarize(await conformance.get_test_log(module_id))
    return failed


async def rotate_keys(conformance, plans, root):
    targets = []
    for plan_id in plans:
        response = await conformance.httpclient.get(conformance.api_url_base + 'api/plan/' + plan_id)
        response.raise_for_status()
        for module in response.json().get('modules', []):
            if module.get('testModule') == ROTATE:
                targets.append((plan_id, module.get('variant')))
    if not targets:
        print('No plan has ' + ROTATE)
        return True
    for attempt in range(1, ATTEMPTS + 1):
        targets = await rotate_once(conformance, targets, root)
        if not targets:
            return True
        if attempt < ATTEMPTS:
            # A module that still read the old JWKS after the wait is run again
            # with one more rotation, so one slow location does not fail the run.
            print('{} of the modules failed; rotating once more for them'.format(len(targets)))
    return False


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--log', required=True)
    parser.add_argument('--rotate-keys', action='store_true')
    parser.add_argument('--runner-exit', type=int, default=None)
    args = parser.parse_args()
    with open(args.log, encoding='utf-8', errors='replace') as file:
        log = re.sub(r'\x1b\[[0-9;]*m', '', file.read())
    conformance = Conformance(os.environ['CONFORMANCE_SERVER'], os.environ['CONFORMANCE_TOKEN'], verify_ssl=True)
    try:
        await print_failures(conformance, log)
        rotation_passed = None
        if args.rotate_keys and ROTATE in log:
            rotation_passed = await rotate_keys(conformance, plan_ids(log), os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    finally:
        await conformance.close_client()
    if args.runner_exit is None:
        return 1 if rotation_passed is False else 0
    if run_passed(log, args.runner_exit, rotation_passed):
        print('The run passed')
        return 0
    return 1


if __name__ == '__main__':
    sys.exit(asyncio.run(main()))
