import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, renameSync } from 'node:fs';
import { customize } from './lib/customize.js';
import { flags, profiles } from './lib/profiles.js';
import { ROOT_DIR } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
const args = process.argv.slice(2);
const check = args[0] === '--check';
if (check) args.shift();
const selected = profiles.filter(profile => !args.length || profile === args[0]);
if (!selected.length || args.length > 1) throw new Error('Usage: generate [--check] [' + profiles.join('|') + ']');
for (const profile of selected) {
  const out = mkdtempSync('.build-');
  try {
    execFileSync('node_modules/.bin/maronn-oidc', ['generate', 'hono', '--db', 'sql', ...flags(profile), '-o', out],
      { stdio: ['ignore', 'ignore', 'inherit'] });
    customize(out, profile);
    const target = 'apps/' + profile + '/src';
    if (check) {
      // Compare complete trees, including CLI metadata and extra or missing files.
      const diff = spawnSync('git', ['diff', '--no-index', '--no-renames', '--name-status', '--', target, out],
        { stdio: 'inherit' });
      if (diff.status !== 0) {
        console.error(target + ' differs from the customized CLI output or could not be compared.');
        process.exitCode = 1;
      } else {
        console.log(target + ' matches the customized CLI output');
      }
      continue;
    }
    rmSync(target, { recursive: true, force: true });
    renameSync(out, target);
    console.log(profile + '  maronn-oidc generate hono --db sql ' + flags(profile).join(' ') + ' → ' + target + '/');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
