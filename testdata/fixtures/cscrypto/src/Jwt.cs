using Microsoft.IdentityModel.Tokens;

namespace Fixture
{
    public class Jwt
    {
        public void Algorithms()
        {
            var rs = SecurityAlgorithms.RsaSha256; // mirasec:expect RS256
            var rs384 = SecurityAlgorithms.RsaSha384; // mirasec:expect RS384
            var rs512 = SecurityAlgorithms.RsaSha512; // mirasec:expect RS512
            var ps = SecurityAlgorithms.RsaSsaPssSha256; // mirasec:expect PS256
            var es = SecurityAlgorithms.EcdsaSha256; // mirasec:expect ES256
            var es384 = SecurityAlgorithms.EcdsaSha384; // mirasec:expect ES384
            var es512 = SecurityAlgorithms.EcdsaSha512; // mirasec:expect ES512
            var literal = "RS256"; // mirasec:expect RS256
            var literalEs = "ES384"; // mirasec:expect ES384
            var literalPs = "PS512"; // mirasec:expect PS512
        }

        public bool Selects(JwtAlgorithmName algorithm)
        {
            switch (algorithm)
            {
                case JwtAlgorithmName.RS256: // mirasec:expect RS256
                case JwtAlgorithmName.ES512: // mirasec:expect ES512
                    return true;
                case JwtAlgorithmName.RS2048: // mirasec:expect RSA
                    return true;
                default:
                    return false;
            }
        }

        public string Name() => nameof(JwtAlgorithmName.PS384); // mirasec:expect PS384
    }
}
