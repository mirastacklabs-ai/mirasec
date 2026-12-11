class Wrapper
  def rsa_sign(data) # mirasec:expect RSA heuristic
    custom(data)
  end

  def ecdsa_verify(data, sig) # mirasec:expect ECDSA heuristic
    custom(data, sig)
  end

  def generate_ed25519 # mirasec:expect ED25519 heuristic
    custom
  end

  def rsa_key
    @rsa_key
  end

  def parse_rsa_key(key)
    key
  end
end
