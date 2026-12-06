const crypto = require('crypto');
it('generates', () => {
  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // mirasec:expect RSA
  const alg = 'ES384'; // mirasec:expect ES384
});
