import assert from 'node:assert/strict';
import test from 'node:test';
import { mtlsRequestOf } from '../generated/sp/features/mtls/request.js';
import { readClientCertificate } from '../generated/sp/features/mtls/certificate.js';
import { presentsRegisteredSubject } from '../generated/sp/features/mtls/subject.js';

const verified = {
  certPresented: '1', certVerified: 'SUCCESS', certRevoked: '0',
  certFingerprintSHA256: 'FBFF'.repeat(16), certSubjectDNRFC2253: 'CN=issuer',
};

function input(tlsClientAuth?: Record<string, string>) {
  const request = new Request('https://mtls.example.org/token', {
    headers: { 'Client-Cert': ':YWJj:', 'X-Forwarded-Client-Cert': 'CN=issuer', DPoP: 'proof' },
  });
  return mtlsRequestOf(tlsClientAuth ? Object.assign(request, { cf: { tlsClientAuth } }) : request);
}

test('the generated mTLS mapper requires all verified edge fields and never falls back to headers', async () => {
  assert.equal(await readClientCertificate(input()), undefined);
  for (const field of Object.keys(verified)) {
    const missing: Record<string, string> = { ...verified };
    delete missing[field];
    assert.equal(await readClientCertificate(input(missing)), undefined);
  }
  for (const certFingerprintSHA256 of ['0'.repeat(63), 'ff'.repeat(33), 'zz'.repeat(32), '']) {
    assert.equal(await readClientCertificate(input({ ...verified, certFingerprintSHA256 })), undefined);
  }
  const request = input(verified);
  assert.equal(request.dpop, 'proof');
  const cert = await readClientCertificate(request);
  assert.equal(cert?.x5tS256, Buffer.from(verified.certFingerprintSHA256, 'hex').toString('base64url'));
  assert.equal(cert?.subjectDn, 'CN=issuer');
});

test('a static client must register the exact verified DN without a competing SAN', async () => {
  const cert = await readClientCertificate(input(verified));
  assert.ok(cert);
  const client = { clientId: 'client', clientType: 'confidential' as const, tlsClientAuthSubjectDn: 'CN=issuer' };
  assert.equal(presentsRegisteredSubject(client, cert), true);
  const ambiguous = { ...client, tlsClientAuthSanDns: 'issuer.example.org' };
  assert.equal(presentsRegisteredSubject(ambiguous, cert), false);
  const dynamic = { ...client, registrationMetadata: { tls_client_auth_san_email: 'issuer@example.org' } };
  assert.equal(presentsRegisteredSubject(dynamic, cert), false);
  assert.equal(presentsRegisteredSubject(client, { ...cert, subjectDn: 'CN=ISSUER' }), false);
});
