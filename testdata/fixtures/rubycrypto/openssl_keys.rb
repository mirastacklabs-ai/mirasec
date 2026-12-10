require 'openssl'

# Key generation and loading through the OpenSSL bindings.
module Keys
  def self.rsa(bits)
    OpenSSL::PKey::RSA.new(bits) # mirasec:expect RSA
  end

  def self.big_rsa
    OpenSSL::PKey::RSA.generate(4096) # mirasec:expect RSA
  end

  def self.dsa
    OpenSSL::PKey::DSA.generate(2048) # mirasec:expect DSA
  end

  def self.dh
    OpenSSL::PKey::DH.new(2048) # mirasec:expect DH
  end

  def self.ec_named
    OpenSSL::PKey::EC.generate("prime256v1") # mirasec:expect PRIME256V1
  end

  def self.ec_single_quoted
    ::OpenSSL::PKey::EC.new('secp384r1') # mirasec:expect SECP384R1
  end

  def self.ec_from_der(der)
    OpenSSL::PKey::EC.new(der) # mirasec:expect EC
  end

  def self.ec_dynamic(curve)
    OpenSSL::PKey::EC.generate(curve) # mirasec:expect EC
  end

  def self.group
    OpenSSL::PKey::EC::Group.new('secp521r1') # mirasec:expect SECP521R1
  end

  def self.point(group)
    OpenSSL::PKey::EC::Point.new(group) # mirasec:expect EC
  end

  def self.generic_rsa
    OpenSSL::PKey.generate_key("RSA", rsa_keygen_bits: 3072) # mirasec:expect RSA
  end

  def self.generic_x25519
    OpenSSL::PKey.generate_key('X25519') # mirasec:expect X25519
  end

  def self.generic_ec
    OpenSSL::PKey.generate_key("EC", ec_paramgen_curve: "P-256") # mirasec:expect EC,P-256
  end

  def self.lower_case_name
    OpenSSL::PKey.generate_key("rsa", rsa_keygen_bits: 2048) # mirasec:expect RSA
  end

  def self.unprefixed
    PKey::RSA.new(2048) # mirasec:expect RSA
  end

  def self.unprefixed_ec(der)
    PKey::EC.new(der) # mirasec:expect EC
  end

  def self.load(path)
    OpenSSL::PKey.read(File.read(path)) # mirasec:expect PUBLIC-KEY
  end
end
