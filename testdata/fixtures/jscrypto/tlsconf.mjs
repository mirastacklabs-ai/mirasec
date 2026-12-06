import https from 'node:https';
import crypto from 'node:crypto';

export const alg = { name: 'ECDSA', namedCurve: 'P-384' }; // mirasec:expect ECDSA
export const kem = { name: 'X25519' }; // mirasec:expect X25519

export const options = {
  ecdhCurve: 'X25519:prime256v1', // mirasec:expect TLS-KEX-CLASSICAL
  cert: 'c',
};
export const server = https.createServer(options);
export const pair = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 3072 }); // mirasec:expect RSA-PSS
