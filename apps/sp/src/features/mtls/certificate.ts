import type { ClientCertificate as Certificate } from './rfc9440.js';
export { certificateThumbprintOf } from './rfc9440.js';
export { readClientCertificate, type MtlsRequestInput } from '../../../mtls.js';
export type ClientCertificate = Certificate & { readonly subjectDn: string };
