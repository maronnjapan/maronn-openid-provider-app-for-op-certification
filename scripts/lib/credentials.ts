import { createCipheriv, createDecipheriv, createPublicKey, createPrivateKey, generateKeyPairSync, hkdfSync, randomBytes, randomUUID } from 'node:crypto';
import type { Jwk } from '@maronn-openid-connect/core';

export type SigningJwk = import('node:crypto').webcrypto.JsonWebKey & { kid: string; alg: string; use: 'sig' };
export type ClientCertificate = { id: string; cert: string; key: string; subject: string; expires: string };
export interface DeploymentCredentials {
  suite?: string;
  signing: SigningJwk[];
  nonce: string;
  passwords: Record<string, string>;
  clientSecrets: Record<string, string>;
  clientKeys: Record<string, SigningJwk>;
  certificates: Record<string, ClientCertificate>;
}

export function secret() {
  return randomBytes(32).toString('base64url');
}

export function signingKey(alg: 'RS256' | 'ES256' | 'PS256'): SigningJwk {
  const pair = alg === 'ES256'
    ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { ...pair.privateKey.export({ format: 'jwk' }), kid: randomUUID(), alg, use: 'sig' };
}

export function publicKey(key: SigningJwk): Jwk {
  const pub = createPublicKey(createPrivateKey({ key, format: 'jwk' })).export({ format: 'jwk' });
  return { ...pub, alg: key.alg, kid: key.kid, use: key.use } as Jwk;
}

export function createDeploymentCredentials(fapi: boolean): DeploymentCredentials {
  return {
    signing: fapi ? [signingKey('ES256'), signingKey('RS256')] : [signingKey('RS256')],
    nonce: secret(),
    passwords: { 'test-user': secret(), 'deny-user': secret() },
    clientSecrets: {}, clientKeys: {}, certificates: {},
  };
}

// CI runners have no shared disk. The API token stays on the runner, never in Worker bindings.
// Bind the encrypted backup to this account, zone and Worker and use a new salt and IV per write.
export function seal(state: DeploymentCredentials, key: string, context: string): string {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(hkdfSync('sha256', key, salt, context, 32)), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(state)), cipher.final()]);
  return Buffer.concat([salt, iv, cipher.getAuthTag(), data]).toString('base64');
}

export function unseal(value: string, key: string, context: string): DeploymentCredentials {
  const data = Buffer.from(value, 'base64');
  const derived = hkdfSync('sha256', key, data.subarray(0, 32), context, 32);
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(derived), data.subarray(32, 44));
  decipher.setAuthTag(data.subarray(44, 60));
  return JSON.parse(Buffer.concat([decipher.update(data.subarray(60)), decipher.final()]).toString());
}
