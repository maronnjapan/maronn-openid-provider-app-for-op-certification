import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, renameSync } from 'node:fs';
import { customize } from './lib/customize.js';
import { flags, profiles } from './lib/profiles.js';
import { ROOT_DIR } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
const args = process.argv.slice(2);
if (args.length > 1 || args.length === 1 && args[0] !== '--check') throw new Error('Usage: generate [--check]');
const check = args[0] === '--check';
mkdirSync('generated', { recursive: true });
for (const profile of profiles) {
  const out = mkdtempSync('generated/.build-');
  try {
    execFileSync('node_modules/.bin/maronn-oidc', ['generate', 'hono', '--db', 'sql', ...flags(profile), '-o', out],
      { stdio: ['ignore', 'ignore', 'inherit'] });
    customize(out, profile);
    const target = 'generated/' + profile;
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
    console.log(profile + '  maronn-oidc generate hono --db sql ' + flags(profile).join(' ') + ' → ' + target + '/worker.ts');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
