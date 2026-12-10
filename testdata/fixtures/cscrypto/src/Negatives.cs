using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fixture
{
    // Types, lifecycle calls, hashes, symmetric crypto and comments are not sites.
    /// <summary>Uses RSA.Create(2048) and ECDsa.Create() only in documentation.</summary>
    public class Negatives
    {
        private RSA _rsa;
        private ECDsa _ec;
        private X509Certificate2 _cert;

        public Negatives(RSA rsa, ECDsa ec, X509Certificate2 cert)
        {
            _rsa = rsa;
            _ec = ec;
            _cert = cert;
        }

        // var skipped = RSA.Create(2048);
        public void Other()
        {
            var size = _rsa.KeySize;
            _rsa.Dispose();
            _ec.Dispose();
            var sha = SHA256.Create();
            var aes = Aes.Create();
            var mac = new HMACSHA256(new byte[32]);
            var bytes = RandomNumberGenerator.GetBytes(16);
            var hs = nameof(HashAlgorithmName.SHA256);
            var thumb = _cert.Thumbprint;
            var exported = _rsa.ExportRSAPublicKey();
            Console.WriteLine("HS256 is symmetric");
        }

        public bool Is(object o) => o is RSA || o is ECDsa || o is X509Certificate2;
    }
}
