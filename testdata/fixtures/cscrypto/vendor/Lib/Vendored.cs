using System.Security.Cryptography;

namespace Vendored
{
    public class Lib
    {
        public RSA Make() => RSA.Create(4096); // mirasec:expect RSA scope=vendored
    }
}
