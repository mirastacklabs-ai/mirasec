package example.tail;

public class NoNewline {
    void run() throws Exception {
        java.security.KeyFactory.getInstance("RSA"); // mirasec:expect RSA
        java.security.Signature.getInstance("SHA256withRSA"); } // mirasec:expect SHA256withRSA