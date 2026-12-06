'use strict';
const crypto = require('crypto');
const { createPublicKey, createPrivateKey } = require('crypto');
const tls = require('tls');

// Hand-written fixture: every line that must be reported ends with a marker.
function generate() {
  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // mirasec:expect RSA
  crypto.generateKeyPair('ec', { namedCurve: 'P-256' }, () => {}); // mirasec:expect EC
  crypto.generateKeyPairSync('ed25519'); // mirasec:expect ED25519
  crypto.generateKeyPairSync('x25519'); // mirasec:expect X25519
  crypto.generateKeyPairSync('aes', { length: 256 });
}

function sign(data, pem) {
  const signer = crypto.createSign('sha256'); // mirasec:expect PRIVATE-KEY
  signer.update(data);
  const verifier = crypto.createVerify('sha256'); // mirasec:expect PUBLIC-KEY
  crypto.sign(null, data, pem); // mirasec:expect PRIVATE-KEY
  crypto.verify(null, data, pem, Buffer.alloc(0)); // mirasec:expect PUBLIC-KEY
  return [signer, verifier];
}

function agree() {
  crypto.createECDH(curveName); // mirasec:expect ECDH
  crypto.createDiffieHellman(2048); // mirasec:expect DH
  crypto.getDiffieHellman('modp14'); // mirasec:expect DH
  crypto.publicEncrypt(pem, data); // mirasec:expect RSA
}

function load(pem, key) {
  createPublicKey(pem); // mirasec:expect PUBLIC-KEY
  createPrivateKey(pem); // mirasec:expect PRIVATE-KEY
  if (key.asymmetricKeyType === 'ed25519') return true; // mirasec:expect ED25519
  return key.asymmetricKeyType;
}

const ALGS = ['RS256', 'HS256']; // mirasec:expect RS256
const HMAC = ['HS256', 'HS384'];
const server = tls.createServer({ cert: 'a', key: 'b' }); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
// crypto.generateKeyPairSync('rsa') and "RS256" in a comment
const jws = require('jws');
function wrapped(token, alg, key) {
  jws.sign({ header: { alg }, payload: 'p', secret: key }); // mirasec:expect PRIVATE-KEY
  return jws.verify(token, alg, key); // mirasec:expect PUBLIC-KEY
}

/**
 * @param {'RS256'} alg documented in a block comment
 */
/* const hidden = ['ES384']; */
const ALG_TYPE = 1;
module.exports = { generate, sign, agree, load, ALGS, HMAC, server };
