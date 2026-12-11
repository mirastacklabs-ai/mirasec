require 'openssl'

def plain_sign(key, data)
  key.sign(OpenSSL::Digest.new('SHA256'), data) # mirasec:expect PUBLIC-KEY heuristic
end

def plain_verify(key, sig, data)
  key.verify(OpenSSL::Digest::SHA256.new, sig, data) # mirasec:expect PUBLIC-KEY heuristic
end

def string_digest(key, data)
  key.sign('SHA256', data) # mirasec:expect PUBLIC-KEY heuristic
end

def pss_sign(key, data)
  key.sign_pss('SHA256', data, salt_length: :digest, mgf1_hash: 'SHA256') # mirasec:expect RSA-PSS
end

def pss_verify(key, sig, data)
  key.verify_pss('SHA256', sig, data, salt_length: :auto, mgf1_hash: 'SHA256') # mirasec:expect RSA-PSS
end

def asn1_sign(key, digest)
  key.dsa_sign_asn1(digest) # mirasec:expect ECDSA
end

def asn1_verify(key, digest, sig)
  key.dsa_verify_asn1(digest, sig) # mirasec:expect ECDSA
end

def encrypt(key, msg)
  key.public_encrypt(msg, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING) # mirasec:expect RSA
end

def decrypt(key, blob)
  key.private_decrypt(blob) # mirasec:expect RSA
end

def agree(key, peer)
  key.dh_compute_key(peer) # mirasec:expect ECDH
end

def agree_ec(key, peer)
  key.compute_key(peer.public_key) # mirasec:expect DH
end

def derive_secret(pkey, peer)
  pkey.derive(peer) # mirasec:expect PUBLIC-KEY heuristic
end

def stretch(kdf, password)
  kdf.derive(password)
end
