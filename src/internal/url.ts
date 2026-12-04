export class UnsafeUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeUrlError';
  }
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

/**
 * Allow https, and http only for loopback. Reject credentials and non-http(s) protocols.
 * Returns the URL without a trailing slash on the path-only origin form used for issuers.
 */
export function assertFetchableUrl(raw: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrlError(`${label} is not a valid URL`);
  }
  if (url.username || url.password) {
    throw new UnsafeUrlError(`${label} must not include credentials`);
  }
  const host = url.hostname.toLowerCase();
  const loopback = LOCAL_HOSTS.has(host);
  if (url.protocol === 'https:') {
    return url;
  }
  if (url.protocol === 'http:' && loopback) {
    return url;
  }
  throw new UnsafeUrlError(`${label} must use HTTPS`);
}

/** Compare issuers ignoring a trailing slash, hash, query, and default ports. */
export function canonicalIssuer(raw: string): string {
  const url = assertFetchableUrl(raw, 'Issuer');
  url.hash = '';
  url.search = '';
  let text = url.toString();
  if (text.endsWith('/')) {
    text = text.slice(0, -1);
  }
  return text;
}

/** Reject an authorize or token URL whose origin is not the pinned issuer. */
export function assertSameIssuerOrigin(url: URL, issuer: string, label: string): void {
  const pinned = new URL(canonicalIssuer(issuer));
  if (url.origin !== pinned.origin) {
    throw new UnsafeUrlError(`${label} must use the pinned issuer origin`);
  }
}

export function assertRedirectUri(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrlError('redirectUri is not a valid URL');
  }
  const protocol = url.protocol.toLowerCase();
  if (protocol === 'javascript:' || protocol === 'data:' || protocol === 'vbscript:' || protocol === 'file:') {
    throw new UnsafeUrlError('redirectUri uses a forbidden protocol');
  }
  return url.toString();
}
