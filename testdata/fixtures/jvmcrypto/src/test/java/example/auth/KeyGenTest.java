package example.auth;

import java.security.*;

public class KeyGenTest {
    void run() throws Exception {
        KeyPairGenerator.getInstance("RSA"); // mirasec:expect RSA
        KeyPairGenerator.getInstance("EC"); // mirasec:expect EC
        KeyPairGenerator.getInstance("DSA"); // mirasec:expect DSA
        Signature.getInstance("SHA256withECDSA"); // mirasec:expect SHA256withECDSA
        new SecureRandom(); // mirasec:safe SecureRandom
    }
}
