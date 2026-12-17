import test from 'node:test';
import assert from 'node:assert/strict';
import { browserFor, matches } from '../scripts/conformance.js';

test('plan filters match plan ids with globs', () => {
  assert.ok(matches('basic', ['*']));
  assert.ok(matches('dynamic-3', ['basic', 'dynamic-*']));
  assert.ok(!matches('formpost-basic', ['basic']));
  assert.ok(matches('rp-initiated-logout-0', ['rp-initiated-logout-*']));
});

test('browser automation logs in, approves consent and confirms logout on the provider', () => {
  const issuer = 'https://op.example.org';
  const [authorize, logout] = browserFor(issuer, 'secret-password', true);
  assert.equal(authorize.match, issuer + '/authorize*');
  assert.deepEqual(authorize.tasks.map(task => task.task), ['Login', 'Consent', 'Verify Complete']);
  assert.equal(authorize.tasks[0].match, issuer + '/login*');
  assert.ok(JSON.stringify(authorize.tasks[0].commands).includes('secret-password'));
  assert.equal(authorize.tasks[1].match, issuer + '/consent*');
  assert.equal(logout.match, issuer + '/logout*');
  assert.equal(browserFor(issuer, 'x', false).length, 1);
});
