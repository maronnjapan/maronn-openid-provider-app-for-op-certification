import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { isFapi, profiles } from '../scripts/lib/profiles.js';

test('committed providers use the pinned CLI version, selected profiles and current Worker entry points', () => {
  const { devDependencies } = JSON.parse(readFileSync('package.json', 'utf8'));
  for (const profile of profiles) {
    const dir = 'generated/' + profile;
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
    const worker = 'workers/' + (fapi ? 'fapi' : profile) + '.ts';
    assert.equal(readFileSync(dir + '/worker.ts', 'utf8'), readFileSync(worker, 'utf8'),
      dir + ' is out of date. Run pnpm run generate and review the diff.');
  }
});
