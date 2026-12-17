/** The edge supplies this property on the incoming Request. Never read it from headers. */
export interface MtlsRequestInput {
  readonly auth?: IncomingRequestCfProperties['tlsClientAuth'];
  readonly dpop: string | null;
}

export function mtlsRequestOf(request: Request): MtlsRequestInput {
  const { cf } = request as Request<unknown, IncomingRequestCfProperties>;
  return { auth: cf?.tlsClientAuth, dpop: request.headers.get('DPoP') };
}

/** Adapt verified edge metadata to the certificate binding used by the generated OP. */
export async function readClientCertificate({ auth }: MtlsRequestInput) {
  if (auth?.certPresented !== '1' || auth.certVerified !== 'SUCCESS' || auth.certRevoked !== '0') return undefined;
  const hex = auth.certFingerprintSHA256;
  const subjectDn = auth.certSubjectDNRFC2253;
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/i.test(hex) || typeof subjectDn !== 'string' || !subjectDn) {
    return undefined;
  }
  // Cloudflare provides SHA-256 in hex. RFC 8705 uses unpadded base64url.
  const bytes = hex.match(/../g)!.map(pair => Number.parseInt(pair, 16));
  const x5tS256 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { x5tS256, chainVerified: true, subjectDn };
}
