import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isFapi, profiles } from '../scripts/lib/profiles.js';

test('each standalone provider pins its own dependencies and matches the selected CLI profile', () => {
  const { devDependencies } = JSON.parse(readFileSync('package.json', 'utf8'));
  for (const profile of profiles) {
    const app = 'apps/' + profile;
    const dir = app + '/src';
    const fapi = isFapi(profile);
    const config = JSON.parse(readFileSync(dir + '/.maronn-openid-connect.json', 'utf8'));
    assert.equal(config.cliVersion, devDependencies['@maronn-openid-connect/cli'], dir);
    assert.equal(config.framework, 'hono', dir);
    assert.equal(config.db, 'sql', dir);
    assert.equal(config.features.dynamicClientRegistration, profile === 'oidc', dir);
    assert.equal(config.features.rpInitiatedLogout, profile === 'logout', dir);
    assert.equal(config.preset === 'fapi2', fapi, dir);
    if (fapi) {
      assert.deepEqual(config.scopes, ['accounts'], dir);
      assert.equal(config.features.requestObject, profile === 'jar' || profile === 'both', dir);
      assert.equal(config.features.jarm, profile === 'jarm' || profile === 'both', dir);
    }
    const pkg = JSON.parse(readFileSync(app + '/package.json', 'utf8'));
    for (const dep of ['hono', '@maronn-openid-connect/core']) {
      const version = JSON.parse(readFileSync('node_modules/' + dep + '/package.json', 'utf8')).version;
      assert.equal(pkg.dependencies[dep], version, profile);
    }
    const wrangler = JSON.parse(readFileSync(app + '/wrangler.jsonc', 'utf8'));
    assert.equal(wrangler.main, 'worker.ts');
    assert.equal(wrangler.vars.ISSUER, 'http://127.0.0.1:' + wrangler.dev.port);
    assert.equal(!!wrangler.vars.MTLS_ORIGIN, fapi);
  }
});
