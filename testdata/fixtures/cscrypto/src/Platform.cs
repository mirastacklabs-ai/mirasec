using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fixture
{
    public class Platform
    {
        public void Generate(string curveName)
        {
            using var rsa = RSA.Create(2048); // mirasec:expect RSA
            var legacy = new RSACryptoServiceProvider(2048); // mirasec:expect RSA
            var cng = new RSACng(3072); // mirasec:expect RSA
            var ossl = new RSAOpenSsl(2048); // mirasec:expect RSA
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256); // mirasec:expect ECDSA,P-256
            var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384); // mirasec:expect ECDSA,P-384
            var ec521 = new ECDsaCng(ECCurve.NamedCurves.nistP521); // mirasec:expect ECDSA,P-521
            var bp = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1); // mirasec:expect ECDSA,brainpoolP256r1
            var plain = ECDsa.Create(); // mirasec:expect ECDSA
            var named = ECCurve.CreateFromFriendlyName("nistP256"); // mirasec:expect P-256
            var dynamic = ECCurve.CreateFromFriendlyName(curveName); // mirasec:expect EC
            var split = ECDsa.Create( // mirasec:expect ECDSA
                ECCurve.NamedCurves.nistP256); // mirasec:expect P-256
            var splitDh = ECDiffieHellman.Create( // mirasec:expect ECDH
                ECCurve.NamedCurves.nistP384); // mirasec:expect P-384
            var dh = ECDiffieHellman.Create(); // mirasec:expect ECDH
            var dhCng = new ECDiffieHellmanCng(256); // mirasec:expect ECDH
            var dsa = DSA.Create(2048); // mirasec:expect DSA
            var dsaLegacy = new DSACryptoServiceProvider(); // mirasec:expect DSA
        }

        public void Load(byte[] pkcs8, byte[] spki, byte[] pkcs1, string pem, RSA target, ECDsa ecTarget)
        {
            target.ImportRSAPrivateKey(pkcs1, out _); // mirasec:expect PRIVATE-KEY
            target.ImportPkcs8PrivateKey(pkcs8, out _); // mirasec:expect PRIVATE-KEY
            target.ImportSubjectPublicKeyInfo(spki, out _); // mirasec:expect PUBLIC-KEY
            target.ImportRSAPublicKey(pkcs1, out _); // mirasec:expect PUBLIC-KEY
            target.ImportFromPem(pem); // mirasec:expect PRIVATE-KEY
            ecTarget.ImportECPrivateKey(pkcs8, out _); // mirasec:expect PRIVATE-KEY
            target.ImportParameters(new RSAParameters()); // mirasec:expect PRIVATE-KEY
        }

        public void SignAndEncrypt(RSA rsa, ECDsa ec, byte[] data, byte[] sig)
        {
            var s1 = ec.SignData(data, HashAlgorithmName.SHA256); // mirasec:expect PUBLIC-KEY heuristic
            var ok1 = ec.VerifyData(data, sig, HashAlgorithmName.SHA256); // mirasec:expect PUBLIC-KEY heuristic
            var s2 = ec.SignHash(data); // mirasec:expect PUBLIC-KEY heuristic
            var s3 = rsa.SignData(data, HashAlgorithmName.SHA256, // mirasec:expect PUBLIC-KEY heuristic
                RSASignaturePadding.Pkcs1); // mirasec:expect RSASSA-PKCS1-v1_5
            var s4 = rsa.SignHash(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // mirasec:expect PUBLIC-KEY,RSA-PSS
            var e1 = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // mirasec:expect RSA-OAEP
            var e2 = rsa.Decrypt(data, RSAEncryptionPadding.Pkcs1); // mirasec:expect RSA
        }

        public void Certificates(X509Certificate2 cert, byte[] raw, string pem, ECDiffieHellman peer)
        {
            var rsaPub = cert.GetRSAPublicKey(); // mirasec:expect RSA
            var rsaPriv = cert.GetRSAPrivateKey(); // mirasec:expect RSA
            var ecPub = cert.GetECDsaPublicKey(); // mirasec:expect ECDSA
            var ecPriv = cert.GetECDsaPrivateKey(); // mirasec:expect ECDSA
            var dsaPub = cert.GetDSAPublicKey(); // mirasec:expect DSA
            var loaded = new X509Certificate2(raw); // mirasec:expect X.509
            var fromPem = X509Certificate2.CreateFromPem(pem); // mirasec:expect X.509
            var withKey = cert.CopyWithPrivateKey(RSA.Create()); // mirasec:expect PRIVATE-KEY,RSA
            var secret = peer.DeriveKeyMaterial(peer.PublicKey); // mirasec:expect ECDH heuristic
        }
    }
}
