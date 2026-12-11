using System.Security.Cryptography;

namespace Fixture.Tests
{
    public class PlatformTests
    {
        public void Roundtrip()
        {
            using var rsa = RSA.Create(2048); // mirasec:expect RSA scope=test
            using var ec = ECDsa.Create(); // mirasec:expect ECDSA scope=test
        }
    }
}
