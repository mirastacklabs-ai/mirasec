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

// a JWT alg literal inside a type-only construct is not a site (type-only is not use)
type Alg = 'RS256' | 'ES256';
export type Algs = 'PS256' | 'ES384';
declare type DeclAlg = 'ES512';
export declare type ExpDeclAlg = 'ES512';
interface Hdr { alg: 'RS256' }
export interface Hdr2 { typ: string; alg: 'ES512' }
type Multi =
  | 'RS384'
  | 'ES256';
type Ed = 'EdDSA';
export interface EdHdr { alg: 'EdDSA' }

// value uses stay sites
const header = { alg: 'RS256' }; // mirasec:expect RS256
const algorithms = ['PS256', 'ES384', 'ES512']; // mirasec:expect PS256,ES384,ES512
const many = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384']; // mirasec:expect RS256,RS384,RS512,PS256,PS384,PS512,ES256,ES384
const typed = 'ES384'; // mirasec:expect ES384
const typeCheck = (x: string) => x === 'PS512'; // mirasec:expect PS512
const interfaceName = { interface: 'RS384' }; // mirasec:expect RS384
const edKind = { alg: 'EdDSA' }; // mirasec:expect EdDSA

// round 2: the type-only guard needs the declaration shape (type Name =, interface Name)
type = 'RS256'; // mirasec:expect RS256
if (type === 'ES256' && ok) { go(); } // mirasec:expect ES256
const cfg = {
  type: 'RS384', alg: 'PS384', // mirasec:expect RS384,PS384
};
type Cut = 'RS256'; jwt.verify(t, k, { algorithms: ['PS512'] }); // mirasec:expect PS512
const asA = x as 'RS512'; // mirasec:expect RS512
const sat = y satisfies 'ES512'; // mirasec:expect ES512
const union: 'PS384' | 'PS512' = pick(); // mirasec:expect PS384,PS512
const nine = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512']; // mirasec:expect RS256,RS384,RS512,PS256,PS384,PS512,ES256,ES384
interface Block {
  alg: 'ES384'; // mirasec:expect ES384
}
type Hb = { alg: 'RS384' }; jwt.sign(x, k, { algorithm: 'ES256' }); // mirasec:expect ES256
