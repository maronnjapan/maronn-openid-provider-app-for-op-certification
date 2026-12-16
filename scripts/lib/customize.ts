import { execFileSync } from 'node:child_process';
import { copyFileSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { isFapi, type Profile } from './profiles.js';

/** Fail generation on an unexpected template instead of silently shipping a partial change. */
function replaceOnce(path: string, before: string, after: string) {
  const source = readFileSync(path, 'utf8');
  if (source.split(before).length !== 2) throw new Error('Unexpected CLI output in ' + path);
  writeFileSync(path, source.replace(before, after));
}

/** Apply changes to the temporary output of maronn-oidc, never to the installed package. */
export function customize(out: string, profile: Profile) {
  const fapi = isFapi(profile);
  writeFileSync(out + '/db/instance.ts', "export { createDatabase } from '../../../src/database.js';\n");
  copyFileSync('workers/' + (fapi ? 'fapi' : profile) + '.ts', out + '/worker.ts');

  const features = out + '/features/';
  if (fapi) {
    execFileSync('git', ['apply', '--directory=' + out, 'patches/static-subject-dn.patch'],
      { stdio: ['ignore', 'ignore', 'inherit'] });

    // Use the two mTLS extension points. Keep the original thumbprint helper for registered keys.
    const mtls = features + 'mtls/';
    renameSync(mtls + 'certificate.ts', mtls + 'rfc9440.ts');
    writeFileSync(mtls + 'request.ts', "export { mtlsRequestOf } from '../../../../src/mtls.js';\n");
    writeFileSync(mtls + 'certificate.ts', [
      "import type { ClientCertificate as Certificate } from './rfc9440.js';",
      "export { certificateThumbprintOf } from './rfc9440.js';",
      "export { readClientCertificate, type MtlsRequestInput } from '../../../../src/mtls.js';",
      'export type ClientCertificate = Certificate & { readonly subjectDn: string };',
      '',
    ].join('\n'));

    // Narrow Web API types to the Workers runtime.
    replaceOnce(features + 'dpop/nonce.ts', 'new TextEncoder().encode(secret)', 'Uint8Array.from(new TextEncoder().encode(secret))');
    replaceOnce(features + 'dpop/proof.ts', "new TextDecoder('utf-8', { fatal: true })", "new TextDecoder('utf-8', { fatal: true, ignoreBOM: false })");
  } else if (profile === 'logout') {
    replaceOnce(features + 'backchannel-logout/delivery.ts', "response.type === 'opaqueredirect'", "String(response.type) === 'opaqueredirect'");
    replaceOnce(features + 'rp-initiated-logout/request.ts', 'new Map<string, FormDataEntryValue>()', 'new Map<string, string | File>()');
  }
}
