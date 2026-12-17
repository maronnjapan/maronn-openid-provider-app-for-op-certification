import test from 'node:test';
import assert from 'node:assert/strict';
import { browserFor, matches, overridesFor, withRealBrowser } from '../scripts/conformance.js';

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
  const sessions = browserFor(issuer, 'x', true).slice(2).map(entry => entry.match);
  assert.deepEqual(sessions, ['*/test/*/second_session_verify*', '*/test/*/session_verify*']);
});

test('modules that end on a provider page take a screenshot of it', () => {
  const issuer = 'https://op.example.org';
  const overrides = overridesFor(issuer, 'secret-password', true);
  const error = overrides['oidcc-redirect-uri-query-mismatch'].browser[0];
  assert.equal(error.match, issuer + '/authorize*');
  assert.deepEqual(error.tasks[0].commands, [['wait', 'xpath', '//*', 10, 'Error', 'update-image-placeholder']]);
  const login = overrides['oidcc-prompt-login'].browser[0].tasks[0];
  assert.deepEqual(login.commands?.[0], ['wait', 'xpath', '//*', 10, 'Login', 'update-image-placeholder-optional']);
  const [, confirmation] = overrides['oidcc-rp-initiated-logout-bad-id-token-hint'].browser;
  assert.deepEqual(confirmation.tasks.map(task => task.task), ['Expect the logout confirmation page']);
  assert.deepEqual(confirmation.tasks[0].commands, [['wait', 'xpath', '//*', 10, 'Do you want to log out', 'update-image-placeholder']]);
  const [, logout] = overrides['oidcc-rp-initiated-logout-no-params'].browser;
  assert.deepEqual(logout.tasks.map(task => task.task), ['Confirm logout', 'Expect the logged out page']);
  assert.equal(overridesFor(issuer, 'x', false)['oidcc-rp-initiated-logout-no-params'], undefined);
});

test('the reused PAR request_uri module stops at the login page on its first visit', () => {
  const issuer = 'https://op.example.org';
  const [first, second] = overridesFor(issuer, 'secret-password', false)[
    'fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds'].browser;
  assert.equal(first['match-limit'], 1);
  assert.ok(!JSON.stringify(first).includes('secret-password'));
  assert.ok(JSON.stringify(second).includes('secret-password'));
});

test('the user-rejects module denies consent', () => {
  const [entry] = overridesFor('https://op.example.org', 'pw', false)['fapi2-security-profile-final-user-rejects-authentication'].browser;
  assert.deepEqual(entry.tasks.find(task => task.task === 'Consent')?.commands, [['click', 'css', 'button[value=deny]']]);
});

test('with a real browser, the screenshot modules get no scripted steps and keep theirs for real-browser.py', () => {
  const overrides = overridesFor('https://op.example.org', 'pw', true);
  const real = withRealBrowser(overrides);
  for (const module of ['oidcc-prompt-login', 'oidcc-redirect-uri-query-mismatch', 'oidcc-registration-logo-uri',
    'oidcc-rp-initiated-logout-bad-id-token-hint', 'oidcc-rp-initiated-logout-no-params']) {
    assert.deepEqual(real[module].browser, []);
    assert.deepEqual(real[module].real_browser, overrides[module].browser);
  }
  for (const module of ['fapi2-security-profile-final-user-rejects-authentication',
    'fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds']) {
    assert.deepEqual(real[module], overrides[module]);
  }
});
