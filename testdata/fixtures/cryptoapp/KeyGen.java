import java.security.KeyPairGenerator;

public class KeyGen {
    public static void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // mirasec:expect RSA
        kpg.initialize(2048);
    }
}
