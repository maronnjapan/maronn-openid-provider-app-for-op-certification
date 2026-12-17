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
interface BrowserEntry { match: string; 'match-limit'?: number; tasks: BrowserTask[] }
interface IndexEntry { name: string; variant: Record<string, string>; runner: string; file: string }
interface ModuleOverride { browser: BrowserEntry[]; real_browser?: BrowserEntry[] }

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
          commands: [['click', 'css', "form[action='/logout/approve'] button", 'optional']],
        },
        { task: 'Verify Complete', optional: true, match: '*/test/*/post*' },
      ],
    });
    // The suite's session check page runs the OP's check_session_iframe and moves on to the result by itself (OIDC Session Management 1.0 §3).
    for (const step of ['second_session', 'session']) {
      entries.push({
        match: '*/test/*/' + step + '_verify*',
        tasks: [{
          task: 'Check the session', match: '*/test/*/' + step + '_verify*',
          commands: [['wait', 'contains', step + '_result', 20]],
        }],
      });
    }
  }
  return entries;
}

/** One screenshot of the page once it shows `text`, uploaded to the module's image placeholder. */
function screenshot(text: string, optional = false): Command {
  return ['wait', 'xpath', '//*', 10, text, optional ? 'update-image-placeholder-optional' : 'update-image-placeholder'];
}

/**
 * Browser steps for the modules that expect a page instead of a redirect back
 * to the suite. The suite fills each module's image placeholder with a
 * screenshot of that page, as its own CI config does for the reference OP.
 */
export function overridesFor(issuer: string, password: string, logout: boolean): Record<string, ModuleOverride> {
  const [login] = browserFor(issuer, password, false);
  const page = (match: string, task: string, text: string): BrowserEntry => ({
    match: issuer + match,
    tasks: [{ task, match: issuer + match, commands: [screenshot(text)] }],
  });
  const overrides: Record<string, ModuleOverride> = {};
  // The second authorization must show the login page again (OIDC Core 1.0 §3.1.2.1 prompt=login, max_age).
  for (const module of ['oidcc-prompt-login', 'oidcc-max-age-1']) {
    const tasks = login.tasks.map(task => task.task === 'Login'
      ? { ...task, commands: [screenshot('Login', true), ...task.commands!] }
      : task);
    overrides[module] = { browser: [{ ...login, tasks }] };
  }
  // A redirect_uri that is not registered gets the OP's error page, not a redirect (OIDC Core 1.0 §3.1.2.2).
  for (const module of [
    'oidcc-ensure-registered-redirect-uri',
    'oidcc-ensure-redirect-uri-in-authorization-request',
    'oidcc-redirect-uri-query-added',
    'oidcc-redirect-uri-query-mismatch',
  ]) overrides[module] = { browser: [page('/authorize*', 'Expect the error page', 'Error')] };
  // The login page shows the client's logo, policy or terms (OIDC Dynamic Client Registration 1.0 §2).
  for (const module of ['oidcc-registration-logo-uri', 'oidcc-registration-policy-uri', 'oidcc-registration-tos-uri']) {
    overrides[module] = {
      browser: [{
        match: issuer + '/authorize*',
        tasks: [{ task: 'Expect the login page', match: issuer + '/login*', commands: [screenshot('Login')] }],
      }],
    };
  }
  // The first visit to a PAR request_uri must stop at the login page; the second logs in (FAPI 2.0 Security Profile §5.3.2.2 Note 3).
  // No screenshot on the second visit: filling the login placeholder would end the module before the callback arrives.
  overrides['fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds'] = {
    browser: [
      {
        match: issuer + '/authorize*', 'match-limit': 1,
        tasks: [{ task: 'Stop at the login page', match: issuer + '/login*', commands: [['wait', 'xpath', '//*', 10, 'Login']] }],
      },
      login,
    ],
  };
  // The user denies consent, so the OP returns access_denied to the client (FAPI 2.0 Security Profile, OIDC Core 1.0 §3.1.2.6).
  const deny = login.tasks.map(task => task.task === 'Consent'
    ? { ...task, optional: false, commands: [['click', 'css', 'button[value=deny]']] }
    : task);
  overrides['fapi2-security-profile-final-user-rejects-authentication'] = { browser: [{ ...login, tasks: deny }] };
  if (logout) {
    // A request the OP cannot trust (no or a bad id_token_hint, a post_logout_redirect_uri that is not registered)
    // must not be redirected; the OP asks the user whether to log out (RP-Initiated Logout 1.0 §2, §3, §4).
    // The suite asks for a screenshot of that page, so take it before answering.
    const confirmation: BrowserEntry = {
      match: issuer + '/logout*',
      tasks: [{ task: 'Expect the logout confirmation page', match: issuer + '/logout*', commands: [screenshot('Do you want to log out')] }],
    };
    for (const name of [
      'bad-post-logout-redirect-uri',
      'query-added-to-post-logout-redirect-uri',
      'modified-id-token-hint',
      'bad-id-token-hint',
      'no-id-token-hint',
    ]) overrides['oidcc-rp-initiated-logout-' + name] = { browser: [login, confirmation] };
    // Without a redirect, the OP asks before logging out and then shows that the user is logged out (RP-Initiated Logout 1.0 §3, §4).
    const loggedOut: BrowserEntry = {
      match: issuer + '/logout*',
      tasks: [
        {
          task: 'Confirm logout', optional: true, match: issuer + '/logout*',
          commands: [['click', 'css', "form[action='/logout/approve'] button", 'optional']],
        },
        { task: 'Expect the logged out page', match: issuer + '/logout*', commands: [screenshot('Logged out')] },
      ],
    };
    for (const name of ['no-params', 'no-post-logout-redirect-uri', 'only-state']) {
      overrides['oidcc-rp-initiated-logout-' + name] = { browser: [login, loggedOut] };
    }
  }
  return overrides;
}

/** True when the steps upload a screenshot to the module's image placeholder. */
function takesScreenshot(entries: BrowserEntry[]): boolean {
  return entries.some(entry => entry.tasks.some(task => (task.commands ?? []).some(command =>
    String(command[5] ?? '').startsWith('update-image-placeholder'))));
}

/**
 * Hand the screens of the modules that ask for a screenshot to a real browser.
 * The suite's scripted browser stores only the page source; with this, those
 * modules get no scripted steps, so the suite asks "the user" to visit each URL,
 * and scripts/real-browser.py follows the same steps (kept under `real_browser`
 * in the module config) in a visible Chromium and uploads a capture of the
 * whole screen, address bar included, to the placeholder.
 */
export function withRealBrowser(overrides: Record<string, ModuleOverride>): Record<string, ModuleOverride> {
  return Object.fromEntries(Object.entries(overrides).map(([module, override]) => [module,
    takesScreenshot(override.browser) ? { browser: [], real_browser: override.browser } : override]));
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
    'real-browser': { type: 'boolean', default: false },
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
      const overrides = overridesFor(issuer, password, profile === 'logout');
      config.override = { ...config.override, ...(values['real-browser'] ? withRealBrowser(overrides) : overrides) };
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
