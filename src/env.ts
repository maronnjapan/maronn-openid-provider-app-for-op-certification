export interface Env {
  DB: D1Database;
  ISSUER: string;
  SIGNING_KEY: string;
  MTLS_ORIGIN?: string;
  DPOP_NONCE_SECRET?: string;
}
