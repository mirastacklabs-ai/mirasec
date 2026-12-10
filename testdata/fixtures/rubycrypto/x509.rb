require 'openssl'

def parse(pem)
  OpenSSL::X509::Certificate.new(pem) # mirasec:expect X.509
end

def parse_csr(pem)
  OpenSSL::X509::Request.new(pem) # mirasec:expect X.509
end

def issue(cert, key)
  cert.sign(key, OpenSSL::Digest::SHA256.new) # mirasec:expect X.509
end

def trust(store, root)
  store.add_cert(root) # mirasec:expect X.509
end

def chain(store, cert, rest)
  OpenSSL::X509::StoreContext.new(store, cert, rest) # mirasec:expect X.509
end

def empty_store
  OpenSSL::X509::Store.new
end
