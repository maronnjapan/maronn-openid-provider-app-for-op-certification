import { createHash } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import type { Zone } from './cloudflare.js';
import { ScriptError } from './log.js';
import type { Target } from './plans.js';
import { isFapi, profiles, type Profile } from './profiles.js';

export type Operation = 'deploy' | 'dry-run' | 'plans' | 'rotate-oidc-key';
export type DeployTarget = Target & { name: string; uuid: string };
export const planCounts: Record<Profile, number> = { oidc: 13, logout: 24, sp: 12, jar: 8, jarm: 8, both: 8 };

export function providerTargets(zone: Zone, suite: string, operation: Operation) {
  const suffix = createHash('sha256').update(zone.id).digest('hex').slice(0, 8);
  return profiles.filter(profile => operation !== 'rotate-oidc-key' || profile === 'oidc').map(profile => {
    const name = 'maronn-' + profile + '-' + suffix;
    const host = name + '.' + zone.name;
    return {
      name, profile, suite, issuer: 'https://' + host,
      ...(isFapi(profile) ? { mtls: 'https://mtls-' + host } : {}),
    };
  });
}

type Provider = ReturnType<typeof providerTargets>[number];

/** Serialize updates to shared CA hostnames. Report every failure after attempting every provider. */
export async function runProviders(
  operation: Operation,
  targets: Provider[],
  run: (target: Provider) => Promise<void>,
  summary = process.env.GITHUB_STEP_SUMMARY,
) {
  const lines = [
    '## ' + operation + ' (' + targets.length + ' Workers)',
    '',
    '| Worker | Plans | Issuer | mTLS | Result |',
    '|---|---:|---|---|---|',
  ];
  const failures: Profile[] = [];
  for (const target of targets) {
    const { profile, issuer, mtls } = target;
    console.log('[' + operation + '] ' + profile + '  ' + issuer);
    let outcome = 'OK';
    try {
      await run(target);
    } catch (error) {
      outcome = 'FAILED';
      failures.push(profile);
      // Unexpected CLI/API errors may contain credentials. Only show sanitized messages.
      console.error(profile + '  ' + (error instanceof ScriptError ? error.message : '処理に失敗しました。'));
    }
    lines.push('| ' + [profile, planCounts[profile], issuer, mtls ?? '—', outcome].join(' | ') + ' |');
  }
  const report = lines.join('\n') + '\n\n';
  console.log(report);
  if (summary) appendFileSync(summary, report);
  if (failures.length) throw new ScriptError(operation + ' に失敗した Worker は ' + failures.join(', ') + ' です。');
}
