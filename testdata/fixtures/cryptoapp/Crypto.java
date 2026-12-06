import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Crypto {
    public static void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // mirasec:expect RSA
        rsa.initialize(2048);
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC"); // mirasec:expect EC
        ec.initialize(256);
    }
}
