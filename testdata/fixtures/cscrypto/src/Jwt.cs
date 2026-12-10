using System;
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
            var pss = SecurityAlgorithms.RsaSsaPssSha384Signature; // mirasec:expect PS384
            var oaep = SecurityAlgorithms.RsaOAEP; // mirasec:expect RSA-OAEP
            var oaepWrap = SecurityAlgorithms.RsaOaepKeyWrap; // mirasec:expect RSA-OAEP
            var pkcs1 = SecurityAlgorithms.RsaPKCS1; // mirasec:expect RSA
            var v15 = SecurityAlgorithms.RsaV15KeyWrap; // mirasec:expect RSA
            var ecdhEs = SecurityAlgorithms.EcdhEsA256kw; // mirasec:expect ECDH
            var ecdhEsPlain = SecurityAlgorithms.EcdhEs; // mirasec:expect ECDH
        }

        public object Selects(JwtAlgorithmName algorithm)
        {
            switch (algorithm)
            {
                case JwtAlgorithmName.RS256: // mirasec:expect RS256
                    return Create();
                case JwtAlgorithmName.RS2048: // mirasec:expect RSA
                    return Create();
                case JwtAlgorithmName.ES384:
                case JwtAlgorithmName.ES512:
                    throw new NotSupportedException("use the ECDSA factory");
                default:
                    return null;
            }
        }

        public object Build() => Make(JwtAlgorithmName.PS256); // mirasec:expect PS256

        public int Forms(object o, bool flag, JwtAlgorithmName alg, int[] table)
        {
            if (o is JwtAlgorithmName.RS256) { return 0; } // mirasec:expect RS256
            var ternary = flag ? JwtAlgorithmName.ES256 : JwtAlgorithmName.ES384; // mirasec:expect ES256,ES384
            var set = new[] { JwtAlgorithmName.PS256, JwtAlgorithmName.PS384 }; // mirasec:expect PS256,PS384
            var indexed = table[(int)JwtAlgorithmName.ES512]; // mirasec:expect ES512
            var arm = alg switch
            {
                JwtAlgorithmName.RS384 => 1, // mirasec:expect RS384
                JwtAlgorithmName.RS4096 => 2, // mirasec:expect RSA
                _ => 0,
            };
            var wrapped = Pick(
                JwtAlgorithmName.PS512, // mirasec:expect PS512
                alg);
            switch (alg)
            {
                case JwtAlgorithmName.RS256: // mirasec:expect RS256
                case JwtAlgorithmName.RS512: // mirasec:expect RS512
                case JwtAlgorithmName.RS1024: // mirasec:expect RSA
                    return 1;
                case JwtAlgorithmName.ES256: // mirasec:expect ES256
                    {
                        var x = 1;
                        return x;
                    }
                case JwtAlgorithmName.ES384:
                case JwtAlgorithmName.ES512:
                    throw new NotSupportedException("use the ECDSA factory");
            }
            return JwtAlgorithmName.PS384 == alg ? 1 : arm; // mirasec:expect PS384
        }

        public string Name() => nameof(JwtAlgorithmName.PS384); // mirasec:expect PS384
    }
}
