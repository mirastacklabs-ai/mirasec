package example.ssl;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.List;
import javax.net.ssl.SSLContext;

// Mirrors Kafka's DefaultSslEngineFactory: library-default TLS context, a
// quoted key algorithm list and a PKCS8 private key load.
public class TlsFactory {
    private static final List<String> KEY_ALGS = List.of("RSA", "DSA", "EC"); // mirasec:expect RSA

    SSLContext context(String protocol) throws Exception {
        return SSLContext.getInstance(protocol); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
    }

    String keyAlgorithm(boolean rsa) {
        if (rsa) return "RSA"; // mirasec:expect RSA
        return "other";
    }

    PrivateKey load(byte[] der) throws Exception {
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der); // mirasec:expect PRIVATE-KEY
        KeyFactory factory = KeyFactory.getInstance(keyAlgorithm(true)); // mirasec:expect PUBLIC-KEY
        return factory.generatePrivate(spec);
    }

    Object others(String alg, byte[] der, java.io.InputStream in, char[] pw) throws Exception {
        java.security.Signature sig = java.security.Signature.getInstance(alg); // mirasec:expect PUBLIC-KEY
        java.security.KeyPairGenerator kpg = java.security.KeyPairGenerator.getInstance(alg); // mirasec:expect PUBLIC-KEY
        javax.crypto.KeyAgreement ka = javax.crypto.KeyAgreement.getInstance(alg); // mirasec:expect PUBLIC-KEY
        java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509"); // mirasec:expect X.509
        cf.generateCertificate(in); // mirasec:expect X.509
        java.security.KeyStore ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        ks.load(null, null);
        ks.load(in, pw); // mirasec:expect PRIVATE-KEY heuristic
        java.security.KeyStore trustStore = java.security.KeyStore.getInstance("PKCS12");
        trustStore.load(in, pw); // mirasec:expect X.509 heuristic
        java.security.KeyStore clientKeyStore = null;
        clientKeyStore.load(in, pw); // mirasec:expect PRIVATE-KEY heuristic
        java.security.KeyStore sslKeystore = null;
        sslKeystore.load(in, pw); // mirasec:expect PRIVATE-KEY heuristic
        java.security.KeyStore clientTrustStore = null;
        clientTrustStore.load(in, pw); // mirasec:expect X.509 heuristic
        java.security.KeyStore trustKeyStore = null;
        trustKeyStore.load(in, pw); // mirasec:expect X.509 heuristic
        java.security.KeyStore trustedKeyStore = null;
        trustedKeyStore.load(in, pw); // mirasec:expect X.509 heuristic
        java.security.KeyStore serverTRUSTKeystore = null;
        serverTRUSTKeystore.load(in, pw); // mirasec:expect X.509 heuristic
        java.security.KeyStore trusKeyStore = null;
        trusKeyStore.load(in, pw); // mirasec:expect PRIVATE-KEY heuristic
        java.security.KeyStore tks = null;
        tks.load(in, pw); // a bare "tks" variable is not a truststore: unmarked
        java.security.KeyStore ts = null;
        ts.load(in, pw); // a bare "ts" variable is not a truststore: unmarked
        new java.security.spec.X509EncodedKeySpec(der); // mirasec:expect PUBLIC-KEY
        return new Object[] {sig, kpg, ka};
    }

    // List.of("RSA", "DSA") and SSLContext.getInstance(protocol) in a comment
    List<String> hashes() {
        return List.of("SHA-256", "SHA-384");
    }
}
