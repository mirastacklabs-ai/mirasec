package example.auth

object KeySpec {
  val generator = java.security.KeyPairGenerator.getInstance("RSA") // mirasec:expect RSA
}
