require 'rbnacl'

signing = RbNaCl::Signatures::Ed25519::SigningKey.generate # mirasec:expect ED25519
verify = RbNaCl::Signatures::Ed25519::VerifyKey.new(bytes) # mirasec:expect ED25519
gem_key = Ed25519::SigningKey.new(seed) # mirasec:expect ED25519
box = RbNaCl::Box.new(public_key, private_key) # mirasec:expect X25519
priv = RbNaCl::PrivateKey.generate # mirasec:expect X25519
secret = RbNaCl::SecretBox.new(key)
