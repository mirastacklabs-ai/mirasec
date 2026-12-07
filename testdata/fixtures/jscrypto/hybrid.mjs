import tls from 'node:tls';

export const hybrid = tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' }); // mirasec:safe TLS-KEX-HYBRID-MLKEM
export function configured(curve) {
  return tls.createSecureContext({ ecdhCurve: curve }); // mirasec:expect TLS-KEX-CONFIGURABLE
}
