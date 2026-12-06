import { createVerify } from 'crypto';

export const SUPPORTED: string[] = ['ES256', 'HS256']; // mirasec:expect ES256
export const EDDSA = 'EdDSA'; // mirasec:expect EDDSA
export function verify(data: string, sig: string, key: string): boolean {
  return createVerify('RSA-SHA256').update(data).verify(key, sig); // mirasec:expect PUBLIC-KEY
}
export const webcrypto = { name: 'RSA-OAEP', hash: 'SHA-256' }; // mirasec:expect RSA-OAEP
export const split = {
  name: // mirasec:expect RSA-OAEP
    'RSA-OAEP',
};

// type-only declarations naming key types are not sites
export type KeyType = 'RSA' | 'EC' | 'ed25519';
export interface KeyOptions { asymmetricKeyType: 'rsa' | 'ec' }
