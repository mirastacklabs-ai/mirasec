import javax.crypto.Cipher;

public class Wrap {
    public static void run() throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); // mirasec:expect RSA/ECB/PKCS1PADDING
    }
}
