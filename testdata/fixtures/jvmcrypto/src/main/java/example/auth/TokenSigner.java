package example.auth;

import java.security.Signature;

// Hand-written fixture for the JVM crypto regression tests. Every line that
// must be reported ends with an expectation marker comment.
public class TokenSigner {
    static final String DEFAULT_ALG = "RS256"; // mirasec:expect RS256

    Signature rsa() throws Exception {
        return Signature.getInstance("SHA256withRSA"); // mirasec:expect SHA256withRSA
    }

    Signature p1363() throws Exception {
        return Signature.getInstance("SHA256withECDSAinP1363Format"); // mirasec:expect SHA256withECDSAinP1363Format
    }

    String describe(String alg) {
        switch (alg) {
            case "ES256": // mirasec:expect ES256
                return "ec";
            default:
                return "other";
        }
    }
}
