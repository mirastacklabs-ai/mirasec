require 'openssl'

def client
  OpenSSL::SSL::SSLContext.new # mirasec:expect TLS-KEX-LIBRARY-DEFAULT
end
