require 'openssl'

# OpenSSL::PKey::RSA.new(2048) in a comment is not a site.
def check(key)
  raise ArgumentError, 'It has to be an OpenSSL::PKey::RSA instance' unless key.is_a?(OpenSSL::PKey::RSA)
  case key
  when OpenSSL::PKey::EC then key.group
  end
  key.n.num_bits
rescue OpenSSL::PKey::PKeyError
  nil
end

def mac(key, data)
  OpenSSL::HMAC.digest(OpenSSL::Digest::SHA256.new, key, data)
end

def der(values)
  OpenSSL::ASN1::Sequence(values.map { |v| OpenSSL::ASN1::Integer.new(v) }).to_der
end

KTYS = ['oct', OpenSSL::PKey::RSA]
