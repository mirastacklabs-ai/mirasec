package example.ssl;

import java.security.KeyFactory;

// hybrid key loading is not supported by this loader
public class KeyLoader {
    void load() throws Exception {
        KeyFactory.getInstance("RSA"); // mirasec:expect RSA
        KeyFactory.getInstance("DSA"); // mirasec:expect DSA
        KeyFactory.getInstance("EC"); // mirasec:expect EC
        java.security.KeyPairGenerator.getInstance("DSA"); // mirasec:expect DSA
        // KeyPairGenerator.getInstance("RSA");
    }

    /**
     * Tokens are signed with "RS256" by default.
     */
    void documented() {
    }
}
