package example.crlf;

import java.security.KeyPairGenerator;

public class CrlfKeys {
    void run() throws Exception {
        KeyPairGenerator.getInstance("EC"); // mirasec:expect EC
    }
}
