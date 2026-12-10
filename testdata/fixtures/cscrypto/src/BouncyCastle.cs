using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Fixture
{
    public class Bc
    {
        public void Generate(SecureRandom random)
        {
            var rsaGen = new RsaKeyPairGenerator(); // mirasec:expect RSA
            var ecGen = new ECKeyPairGenerator(); // mirasec:expect EC
            var edGen = new Ed25519KeyPairGenerator(); // mirasec:expect Ed25519
            var xGen = new X25519KeyPairGenerator(); // mirasec:expect X25519
            var dsaGen = new DsaKeyPairGenerator(); // mirasec:expect DSA
            var dhGen = new DHKeyPairGenerator(); // mirasec:expect DH
            var byName = GeneratorUtilities.GetKeyPairGenerator("RSA"); // mirasec:expect RSA
        }

        public void Sign(byte[] data)
        {
            var signer = SignerUtilities.GetSigner("SHA256withRSA"); // mirasec:expect SHA256withRSA
            var ecSigner = SignerUtilities.GetSigner("SHA384withECDSA"); // mirasec:expect SHA384withECDSA
            var lower = SignerUtilities.GetSigner("sha256withrsa"); // mirasec:expect sha256withrsa
            var upper = SignerUtilities.GetSigner("SHA512WITHECDSA"); // mirasec:expect SHA512WITHECDSA
            var none = SignerUtilities.GetSigner("NONEwithECDSA"); // mirasec:expect NONEwithECDSA
            var rsaOid = PkcsObjectIdentifiers.Sha256WithRsaEncryption; // mirasec:expect RSASSA-PKCS1-v1_5
            var pssOid = PkcsObjectIdentifiers.IdRsassaPss; // mirasec:expect RSA-PSS
            var ecOid = X9ObjectIdentifiers.ECDsaWithSha256; // mirasec:expect ECDSA
            var cipher = CipherUtilities.GetCipher("RSA/ECB/PKCS1Padding"); // mirasec:expect RSA/ECB/PKCS1Padding
            var agreement = new ECDHBasicAgreement(); // mirasec:expect ECDH
            var dsaSigner = new ECDsaSigner(); // mirasec:expect ECDSA
            var certParser = new X509CertificateParser(); // mirasec:expect X.509
        }
    }
}
