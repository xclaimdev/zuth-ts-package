import { randomUrlSafeString, sha256Base64Url } from '../internal/encoding';

/** RFC 7636 PKCE. The SDK only supports S256. */
export async function createPkcePair(): Promise<{
  verifier: string;
  challenge: string;
  method: 'S256';
}> {
  // 32 bytes → 43 unreserved characters, inside the 43–128 verifier length.
  const verifier = randomUrlSafeString(32);
  const challenge = await sha256Base64Url(verifier);
  return { verifier, challenge, method: 'S256' };
}
