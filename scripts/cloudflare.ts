import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verify } from './lib/verify.js';
import { cloudflare, credentialBackup, database, enableMtls, issueCertificate, ensureFapiTls, selectZone, seedDatabase } from './lib/cloudflare.js';
import { withSecretsFile } from './lib/keys.js';
import { createDeploymentCredentials, signingKey } from './lib/credentials.js';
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
  const { values: options } = parseArgs({ options: {
    'dry-run': { type: 'boolean' }, plans: { type: 'boolean' },
    'rotate-oidc-key': { type: 'boolean' }, 'tls13-zone': { type: 'string' },
  } });
  if (Object.keys(options).length > 1) throw new ScriptError('Use one deployment option at a time.');
  const readOnly = !!options.plans;
  const rotate = !!options['rotate-oidc-key'];
  const dry = !!options['dry-run'];
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!dry && !token) throw new ScriptError('CLOUDFLARE_API_TOKEN が必要です。');
  const api = cloudflare(token ?? '');
  const zone = dry ? { id: 'test', name: 'example.test', account: { id: 'test' } } : await selectZone(api, process.env.CLOUDFLARE_ZONE);
  const suite = process.env.CONFORMANCE_SUITE_URL || 'https://www.certification.openid.net';
  if (new URL(suite).origin !== suite || !suite.startsWith('https://')) throw new ScriptError('CONFORMANCE_SUITE_URL は HTTPS のオリジンにしてください。');
  const key = process.env.OP_STATE_KEY || token!;
  const operation: Operation = dry ? 'dry-run' : readOnly ? 'plans' : rotate ? 'rotate-oidc-key' : 'deploy';
  const targets = providerTargets(zone, suite, operation);
  const minimumTls = operation === 'deploy' ? await ensureFapiTls(api, zone, options['tls13-zone']) : undefined;
  mkdirSync('.deploy/targets', { recursive: true });
  await runProviders(operation, targets, async target => {
    const { name, profile, mtls } = target;
    const fapi = isFapi(profile);
    const uuid = dry ? randomUUID() : await database(api, zone, name, readOnly || rotate);
    const run = (...args: string[]) => cf(args, zone.account.id, profile, dry);
    const config: DeployTarget = { ...target, uuid };
    if (!readOnly) writeFileSync('.deploy/targets/' + profile + '.json', JSON.stringify(config));
    const migrate = (...extra: string[]) => run('d1', 'migrations', 'apply', uuid, '--dir', 'migrations', ...extra);
    if (dry) {
      const temporary = createDeploymentCredentials(fapi);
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
    const backup = credentialBackup(api, zone, config, key);
    const previous = await backup.load();
    if (!previous && (readOnly || rotate)) throw new ScriptError('初回のデプロイが必要です。');
    const credentials = previous ?? createDeploymentCredentials(fapi);
    if (readOnly || rotate) {
      if (credentials.suite) target.suite = credentials.suite;
    } else {
      credentials.suite = suite;
    }
    if (rotate) credentials.signing = [signingKey('RS256'), credentials.signing[0]];
    const { clients, plans } = await createPlans(target, credentials, async id => {
      if (readOnly) throw new ScriptError('証明書の発行または更新が必要です。deploy を実行してください。');
      const certificate = await issueCertificate(api, zone, id);
      // Preserve a newly issued certificate even when a later API request fails.
      credentials.certificates[id] = certificate;
      await backup.save(credentials);
      return certificate;
    });
    if (plans.length !== planCounts[profile]) throw new ScriptError('試験プラン数が想定と異なります。');
    if (!readOnly) {
      await backup.save(credentials);
      await seedDatabase(api, zone, uuid, await seedSql(clients, credentials));
      await withSecretsFile({
        SIGNING_KEY: JSON.stringify(credentials.signing),
        ...(fapi ? { DPOP_NONCE_SECRET: credentials.nonce } : {}),
      }, async file => run('deploy', '--secrets-file', file));
      if (mtls) await enableMtls(api, zone, [new URL(mtls).hostname]);
      await verify(target, credentials, minimumTls);
    }
    planFiles(profile, plans, credentials.passwords);
    console.log('  ' + plans.length + ' plans in .deploy/plans/' + profile);
  });
}

runMain(main);
