import { bindings, defineConfig } from 'cf/config';
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import type { DeployTarget } from './scripts/lib/deploy.js';

// Each mode builds its own generated entry point. The file contains no secrets.
export default defineConfig(({ mode }) => {
  if (!mode || !/^[a-z]+$/.test(mode)) throw new Error('Missing provider mode');
  const file = new URL('./.deploy/targets/' + mode + '.json', import.meta.url);
  const { profile, name, issuer, mtls, uuid } = JSON.parse(readFileSync(file, 'utf8')) as DeployTarget;
  if (profile !== mode) throw new Error('Wrong provider mode');
  return {
    worker: {
      name,
      compatibilityDate: '2026-10-15',
      entrypoint: './generated/' + profile + '/worker.ts',
      workersDev: false,
      previewUrls: false,
      domains: [new URL(issuer).hostname, ...(mtls ? [new URL(mtls).hostname] : [])],
      env: {
        DB: bindings.d1({ name, id: uuid }),
        ISSUER: bindings.text(issuer),
        SIGNING_KEY: bindings.secret(),
        ...(mtls ? { MTLS_ORIGIN: bindings.text(mtls), DPOP_NONCE_SECRET: bindings.secret() } : {}),
      },
    },
  };
});
