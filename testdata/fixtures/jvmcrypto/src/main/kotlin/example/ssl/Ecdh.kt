package example.ssl

import javax.crypto.KeyAgreement

val agreement: KeyAgreement = KeyAgreement.getInstance("ECDH") // mirasec:expect ECDH
