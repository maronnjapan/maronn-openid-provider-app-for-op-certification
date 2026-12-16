import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { verify } from './lib/verify.js';
import { backup, cloudflare, database, enableMtls, issueCertificate, secureHost, selectZone, seedDatabase } from './lib/cloudflare.js';
import { withSecretsFile } from './lib/keys.js';
import { createMaterial, seal, signingKey, unseal } from './lib/material.js';
import { createPlans, seedSql, type Plan } from './lib/plans.js';
import { planCounts, providerTargets, runProviders, type DeployTarget, type Operation } from './lib/deploy.js';
import { isFapi, type Profile } from './lib/profiles.js';
import { runMain, ScriptError } from './lib/log.js';
import { ROOT_DIR } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
process.umask(0o077);

function cf(args: string[], account: string, profile: Profile, dry: boolean) {
  const env: NodeJS.ProcessEnv = { ...process.env, CI: 'true', CLOUDFLARE_ACCOUNT_ID: account };
  if (dry) {
    delete env.CLOUDFLARE_API_TOKEN;
    // The D1 dry run only parses flags. Apply migrations against an isolated local database.
    args = [...args, args[0] === 'd1' ? '--local' : '--dry-run'];
  }
  const result = spawnSync('node_modules/.bin/cf', [
    ...args, '--mode', profile,
  ], { env, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
  if (result.status !== 0) {
    // CLI diagnostics can contain bindings. Keep only the command and the error code.
    const code = result.error?.message ?? ('exit ' + result.status);
    throw new ScriptError('cf ' + (args[0] === 'd1' ? 'd1 migrations apply' : 'deploy') + ' failed (' + code + ')');
  }
}

function planFiles(profile: Profile, plans: Plan[], passwords: Record<string, string>) {
  const directory = '.deploy/plans/' + profile;
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  function save(name: string, value: unknown) {
    writeFileSync(directory + '/' + name + '.json', JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
  }
  save('users', passwords);
  save('index', plans.map(({ name, variant, config }) => {
    save(config.alias, config);
    const runner = name + Object.entries(variant).map(([key, value]) => '[' + key + '=' + value + ']').join('');
    return { name, variant, runner, file: config.alias + '.json' };
  }));
}

async function main() {
  const argv = process.argv.slice(2);
  const readOnly = argv.includes('--plans');
  const rotate = argv.includes('--rotate-oidc-key');
  const dry = argv.includes('--dry-run');
  if (argv.some(arg => !['--dry-run', '--plans', '--rotate-oidc-key'].includes(arg)) ||
      [readOnly, rotate, dry].filter(Boolean).length > 1) throw new ScriptError('Use --dry-run, --plans or --rotate-oidc-key.');
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!dry && !token) throw new ScriptError('CLOUDFLARE_API_TOKEN が必要です。');
  const api = cloudflare(token ?? '');
  const zone = dry ? { id: 'test', name: 'example.test', account: { id: 'test' } } : await selectZone(api, process.env.CLOUDFLARE_ZONE);
  const suite = process.env.CONFORMANCE_SUITE_URL || 'https://www.certification.openid.net';
  if (new URL(suite).origin !== suite || !suite.startsWith('https://')) throw new ScriptError('CONFORMANCE_SUITE_URL は HTTPS のオリジンにしてください。');
  const key = process.env.OP_STATE_KEY || token!;
  const operation: Operation = dry ? 'dry-run' : readOnly ? 'plans' : rotate ? 'rotate-oidc-key' : 'deploy';
  const targets = providerTargets(zone, suite, operation);
  mkdirSync('.deploy/targets', { recursive: true });
  await runProviders(operation, targets, async target => {
    const { name, profile, issuer, mtls } = target;
    const fapi = isFapi(profile);
    const uuid = dry ? randomUUID() : await database(api, zone, name, readOnly || rotate);
    const run = (...args: string[]) => cf(args, zone.account.id, profile, dry);
    const config: DeployTarget = { ...target, uuid };
    if (!readOnly) writeFileSync('.deploy/targets/' + profile + '.json', JSON.stringify(config));
    const migrate = (...extra: string[]) => run('d1', 'migrations', 'apply', uuid, '--dir', 'migrations', ...extra);
    if (dry) {
      const temporary = createMaterial(fapi);
      await withSecretsFile({
        SIGNING_KEY: JSON.stringify(temporary.signing),
        ...(fapi ? { DPOP_NONCE_SECRET: temporary.nonce } : {}),
      }, async file => {
        const state = file + '.d1';
        // Simulate the first deploy and a rerun. The smoke test checks the migration history.
        migrate('--persist-to', state);
        migrate('--persist-to', state);
        run('deploy', '--secrets-file', file);
        const { smokeTest } = await import('./lib/smoke.js');
        await smokeTest(config, temporary, state);
      });
      return;
    }
    if (!readOnly) migrate();
    const store = backup(api, zone, uuid);
    const context = [zone.account.id, zone.id, name].join('/');
    const previous = await store.load();
    if (!previous && (readOnly || rotate)) throw new ScriptError('初回のデプロイが必要です。');
    let material;
    try {
      material = previous ? unseal(previous, key, context) : createMaterial(fapi);
    } catch {
      throw new ScriptError(name + ' の保存済み設定を復号できません。初回と同じ OP_STATE_KEY またはトークンが必要です。');
    }
    if (readOnly || rotate) {
      if (material.suite) target.suite = material.suite;
    } else {
      material.suite = suite;
    }
    if (rotate) material.signing = [signingKey('RS256'), material.signing[0]];
    const persist = () => store.save(seal(material, key, context));
    const { clients, plans } = await createPlans(target, material, async id => {
      if (readOnly) throw new ScriptError('証明書の発行または更新が必要です。deploy を実行してください。');
      const certificate = await issueCertificate(api, zone, id);
      // Preserve a newly issued certificate even when a later API request fails.
      material.certificates[id] = certificate;
      await persist();
      return certificate;
    });
    if (plans.length !== planCounts[profile]) throw new ScriptError('試験プラン数が想定と異なります。');
    if (!readOnly) {
      await persist();
      await seedDatabase(api, zone, uuid, await seedSql(clients, material));
      await withSecretsFile({
        SIGNING_KEY: JSON.stringify(material.signing),
        ...(fapi ? { DPOP_NONCE_SECRET: material.nonce } : {}),
      }, async file => run('deploy', '--secrets-file', file));
      if (mtls) {
        const alias = new URL(mtls).hostname;
        await enableMtls(api, zone, [alias]);
        for (const host of [new URL(issuer).hostname, alias]) await secureHost(api, zone, host);
      }
      await verify(target, material);
    }
    planFiles(profile, plans, material.passwords);
    console.log('  ' + plans.length + ' plans in .deploy/plans/' + profile);
  });
}

runMain(main);
