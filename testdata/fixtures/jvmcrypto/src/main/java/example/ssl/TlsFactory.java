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
        KeyFactory factory = KeyFactory.getInstance(keyAlgorithm(true));
        return factory.generatePrivate(spec);
    }

    // List.of("RSA", "DSA") and SSLContext.getInstance(protocol) in a comment
    List<String> hashes() {
        return List.of("SHA-256", "SHA-384");
    }
}
