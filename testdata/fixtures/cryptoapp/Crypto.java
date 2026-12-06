import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Crypto {
    public static void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
    }
}
