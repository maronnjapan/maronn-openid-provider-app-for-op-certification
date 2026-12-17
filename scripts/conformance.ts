/**
 * Prepare the OIDF conformance suite configs for an unattended run.
 *
 * `pnpm run plans` writes each provider's plan configs, client secrets and the
 * test users' passwords to `.deploy/plans/<profile>/`. This script adds the
 * suite's browser automation to those configs (log in as test-user, approve
 * consent, confirm logout), so the hosted suite can drive the OP's screens
 * without anyone typing a password. It writes the configs and the argument list
 * for the official `run-test-plan.py` to `.deploy/conformance/`.
 *
 *   pnpm run conformance:prepare --profiles oidc,logout --plans 'basic,dynamic-*'
 *
 * The configs hold the test password and client secrets. They are only written
 * under `.deploy/` (ignored by Git) and are masked in GitHub Actions logs.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { runMain, ScriptError } from './lib/log.js';
import { profiles as PROFILES, type Profile } from './lib/profiles.js';
import { ROOT_DIR } from './lib/wrangler.js';

type Command = (string | number)[];
interface BrowserTask { task: string; match: string; optional?: boolean; commands?: Command[] }
interface BrowserEntry { match: string; tasks: BrowserTask[] }
interface IndexEntry { name: string; variant: Record<string, string>; runner: string; file: string }

const USER = 'test-user';

/** The suite's headless browser steps for one provider's screens. */
export function browserFor(issuer: string, password: string, logout: boolean): BrowserEntry[] {
  const callback: BrowserTask = {
    task: 'Verify Complete',
    match: '*/test/*/callback*',
    commands: [['wait', 'id', 'submission_complete', 10]],
  };
  const entries: BrowserEntry[] = [{
    match: issuer + '/authorize*',
    tasks: [
      {
        task: 'Login', optional: true, match: issuer + '/login*',
        commands: [
          ['text', 'id', 'username', USER, 'optional'],
          ['text', 'id', 'password', password, 'optional'],
          ['click', 'css', 'button[type=submit]'],
        ],
      },
      {
        task: 'Consent', optional: true, match: issuer + '/consent*',
        commands: [['click', 'css', 'button[value=approve]']],
      },
      callback,
    ],
  }];
  if (logout) {
    entries.push({
      match: issuer + '/logout*',
      tasks: [
        {
          task: 'Confirm logout', optional: true, match: issuer + '/logout*',
          commands: [['click', 'css', "form[action='/logout/approve'] button"]],
        },
        { task: 'Verify Complete', optional: true, match: '*/test/*/post*' },
      ],
    });
  }
  return entries;
}

/** Glob match on the plan id ("basic", "dynamic-3", "rp-initiated-logout-*"). */
export function matches(id: string, patterns: string[]): boolean {
  return patterns.some(pattern => new RegExp('^' + pattern.split('*').map(part =>
    part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$').test(id));
}

function readJson<T>(file: string): T {
  if (!existsSync(file)) throw new ScriptError(file + ' がありません。先に pnpm run plans を実行してください。');
  return JSON.parse(readFileSync(file, 'utf8')) as T;
}

/** Hide the secret values from the Actions log, including inside the runner's output. */
function mask(value: unknown) {
  if (!process.env.GITHUB_ACTIONS) return;
  if (typeof value === 'string' && value.length >= 8) console.log('::add-mask::' + value);
}

async function main() {
  process.chdir(ROOT_DIR);
  process.umask(0o077);
  const { values } = parseArgs({ options: {
    profiles: { type: 'string', default: 'oidc,logout' },
    plans: { type: 'string', default: '*' },
    out: { type: 'string', default: '.deploy/conformance' },
  } });
  const profiles = values.profiles.split(',').map(p => p.trim()).filter(Boolean) as Profile[];
  for (const profile of profiles) {
    if (!(PROFILES as readonly string[]).includes(profile)) throw new ScriptError('不明なプロファイルです: ' + profile);
  }
  const patterns = values.plans.split(',').map(p => p.trim()).filter(Boolean);
  const out = path.resolve(values.out);
  mkdirSync(out, { recursive: true, mode: 0o700 });

  const runs: { runner: string; file: string; profile: Profile; id: string }[] = [];
  for (const profile of profiles) {
    const directory = '.deploy/plans/' + profile;
    const passwords = readJson<Record<string, string>>(directory + '/users.json');
    const password = passwords[USER];
    if (!password) throw new ScriptError(profile + ' に ' + USER + ' のパスワードがありません。');
    Object.values(passwords).forEach(mask);
    for (const entry of readJson<IndexEntry[]>(directory + '/index.json')) {
      const config = readJson<Record<string, any>>(directory + '/' + entry.file);
      const id = String(config.alias).replace(/^maronn-[0-9a-f]{10}-/, '');
      if (!matches(id, patterns)) continue;
      for (const key of ['client', 'client2', 'client_secret_post']) mask(config[key]?.client_secret);
      const issuer = new URL(config.server.discoveryUrl).origin;
      config.browser = browserFor(issuer, password, profile === 'logout');
      const file = path.join(out, entry.file);
      writeFileSync(file, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
      runs.push({ runner: entry.runner, file, profile, id });
    }
  }
  if (runs.length === 0) throw new ScriptError('指定に合う試験プランがありません: ' + values.plans);
  writeFileSync(path.join(out, 'runs.json'), JSON.stringify(runs, null, 2) + '\n');
  // One argument per line for `xargs -d '\n'`: plan name with variants, then the config file.
  writeFileSync(path.join(out, 'args.txt'), runs.flatMap(run => [run.runner, run.file]).join('\n') + '\n');
  for (const run of runs) console.log('  ' + run.profile + ' ' + run.id + '  ' + run.runner);
  console.log(runs.length + ' plans prepared in ' + path.relative(ROOT_DIR, out));
}

if (import.meta.filename === path.resolve(process.argv[1] ?? '')) runMain(main);
