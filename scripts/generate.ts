import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, renameSync, writeFileSync } from 'node:fs';
import { flags, isFapi, profiles } from './lib/profiles.js';
import { ROOT_DIR } from './lib/wrangler.js';

process.chdir(ROOT_DIR);
mkdirSync('generated', { recursive: true });
for (const profile of profiles) {
  const out = mkdtempSync('generated/.build-');
  try {
    execFileSync('node_modules/.bin/maronn-oidc', ['generate', 'hono', '--db', 'sql', ...flags(profile), '-o', out],
      { stdio: ['ignore', 'ignore', 'inherit'] });
    writeFileSync(out + '/db/instance.ts', "export { createDatabase } from '../../../src/database.js';\n");
    const entry = isFapi(profile) ? 'fapi' : profile;
    copyFileSync('workers/' + entry + '.ts', out + '/worker.ts');
    const target = 'generated/' + profile;
    rmSync(target, { recursive: true, force: true });
    renameSync(out, target);
    console.log('Generated ' + profile);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}
