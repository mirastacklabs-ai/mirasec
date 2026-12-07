package example.ssl;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

// Named-group configuration: classical, hybrid and operator-chosen lists.
public class TlsGroups {
    void classical(SSLParameters params) {
        params.setNamedGroups(new String[] {"x25519", "secp256r1"}); // mirasec:expect TLS-KEX-CLASSICAL
    }

    void hybrid(SSLParameters params) {
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"}); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    }

    void configurable(SSLParameters params, String[] groups) {
        params.setNamedGroups(groups); // mirasec:expect TLS-KEX-CONFIGURABLE
    }

    void property() {
        System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1"); // mirasec:expect TLS-KEX-CLASSICAL
    }

    void propertyHybrid() {
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519"); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    }

    // params.setNamedGroups(new String[] {"x25519"}) in a comment
}
