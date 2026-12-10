using System.Security.Cryptography;

namespace Fixture
{
    public class PostQuantum
    {
        public void Sign(byte[] data, byte[] sig)
        {
            using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); // mirasec:safe ML-DSA
            // Known limit: SignData/VerifyData are matched by name, so the ML-DSA receiver is still
            // reported as a heuristic public-key site (file-level filters are a roadmap item).
            var signature = key.SignData(data); // mirasec:expect PUBLIC-KEY heuristic
            var ok = key.VerifyData(data, sig); // mirasec:expect PUBLIC-KEY heuristic
        }

        public void Others(byte[] spki, byte[] composite)
        {
            using var slh = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); // mirasec:safe SLH-DSA
            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // mirasec:safe ML-KEM
            using var comp = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256); // mirasec:safe ML-DSA
        }

        // Known limit, same cause as SignData: the generic Import* rules match by method name, so
        // an MLDsa/SlhDsa/MLKem import is also reported as a vulnerable PUBLIC-KEY site. The type is
        // on the line above the method so the fixture can mark both findings (file-level filters are
        // a roadmap item).
        public void Imports(byte[] spki)
        {
            using var dsa = MLDsa // mirasec:safe ML-DSA
                .ImportSubjectPublicKeyInfo(spki); // mirasec:expect PUBLIC-KEY
            using var slh = SlhDsa // mirasec:safe SLH-DSA
                .ImportSubjectPublicKeyInfo(spki); // mirasec:expect PUBLIC-KEY
            using var kem = MLKem // mirasec:safe ML-KEM
                .ImportSubjectPublicKeyInfo(spki); // mirasec:expect PUBLIC-KEY
        }
    }
}
