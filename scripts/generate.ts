import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, renameSync } from 'node:fs';
import { customize } from './lib/customize.js';
import { flags, profiles } from './lib/profiles.js';
import { ROOT_DIR } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
mkdirSync('generated', { recursive: true });
for (const profile of profiles) {
  const out = mkdtempSync('generated/.build-');
  try {
    execFileSync('node_modules/.bin/maronn-oidc', ['generate', 'hono', '--db', 'sql', ...flags(profile), '-o', out],
      { stdio: ['ignore', 'ignore', 'inherit'] });
    customize(out, profile);
    const target = 'generated/' + profile;
    rmSync(target, { recursive: true, force: true });
    renameSync(out, target);
    console.log(profile + '  maronn-oidc generate hono --db sql ' + flags(profile).join(' ') + ' → ' + target + '/worker.ts');
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
