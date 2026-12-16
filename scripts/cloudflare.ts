import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { verify } from './lib/verify.js';
import { backup, cloudflare, database, enableMtls, issueCertificate, secureHost, selectZone } from './lib/cloudflare.js';
import { withSecretsFile } from './lib/keys.js';
import { createMaterial, seal, signingKey, unseal } from './lib/material.js';
import { createPlans, seedSql, type Plan, type Target } from './lib/plans.js';
import { isFapi, profiles, type Profile } from './lib/profiles.js';
import { runMain, ScriptError } from './lib/log.js';
import { ROOT_DIR, setAccountId, wrangler } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
process.umask(0o077);

function run(args: string[]) {
  const result = wrangler(args);
  if (!result.ok) {
    // Never echo SQL, private bindings, or command arguments to CI logs.
    const code = result.output.match(/\[code: \d+\]/)?.[0] ?? '';
    throw new ScriptError('wrangler ' + args.slice(0, 2).join(' ') + ' failed ' + code);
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
  const suffix = createHash('sha256').update(zone.id).digest('hex').slice(0, 8);
  if (!dry) setAccountId(zone.account.id);
  mkdirSync('.deploy', { recursive: true });
  for (const profile of profiles) {
    if (rotate && profile !== 'oidc') continue;
    const name = 'maronn-' + profile + '-' + suffix;
    const hostname = name + '.' + zone.name;
    const mtlsHost = 'mtls-' + hostname;
    const fapi = isFapi(profile);
    const hosts = fapi ? [hostname, mtlsHost] : [hostname];
    const target: Target = { profile, suite, issuer: 'https://' + hostname, ...(fapi ? { mtls: 'https://' + mtlsHost } : {}) };
    const uuid = dry ? '00000000-0000-0000-0000-000000000000' : await database(api, zone, name, readOnly || rotate);
    const config = '.deploy/' + profile + '.json';
    const args = ['--config', config];
    writeFileSync(config, JSON.stringify({
      name, main: '../generated/' + profile + '/worker.ts', compatibility_date: '2026-10-15',
      workers_dev: false, preview_urls: false,
      routes: hosts.map(pattern => ({ pattern, custom_domain: true, zone_id: zone.id })),
      d1_databases: [{ binding: 'DB', database_name: name, database_id: uuid, migrations_dir: '../migrations' }],
      vars: { ISSUER: target.issuer, MTLS_ORIGIN: target.mtls },
    }, null, 2));
    console.log(profile + '  ' + target.issuer);
    if (dry) {
      // Use the same secrets-file path as the real upload, with disposable values.
      const temporary = createMaterial(fapi);
      await withSecretsFile({
        SIGNING_KEY: JSON.stringify(temporary.signing),
        ...(fapi ? { DPOP_NONCE_SECRET: temporary.nonce } : {}),
      }, async file => run(['deploy', '--dry-run', '--minify', '--secrets-file', file, ...args]));
      continue;
    }
    if (!readOnly) run(['d1', 'migrations', 'apply', name, '--remote', ...args]);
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
    if (!readOnly) {
      await persist();
      await withSecretsFile({
        SIGNING_KEY: JSON.stringify(material.signing),
        ...(fapi ? { DPOP_NONCE_SECRET: material.nonce } : {}),
      }, async file => {
        const seedFile = file + '.sql';
        writeFileSync(seedFile, await seedSql(clients, material), { mode: 0o600 });
        run(['d1', 'execute', name, '--remote', '--file', seedFile, '--yes', ...args]);
        run(['deploy', '--minify', '--secrets-file', file, ...args]);
      });
      if (fapi) {
        await enableMtls(api, zone, [mtlsHost]);
        for (const host of hosts) await secureHost(api, zone, host);
      }
      await verify(target, material);
    }
    planFiles(profile, plans, material.passwords);
    console.log('  ' + plans.length + ' plans in .deploy/plans/' + profile);
  }
}

runMain(main);
