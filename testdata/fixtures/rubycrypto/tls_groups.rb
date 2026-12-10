require 'openssl'

def classical
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.ecdh_curves = "X25519:P-256" # mirasec:expect TLS-KEX-CLASSICAL
  ctx
end

def hybrid
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.groups = 'X25519MLKEM768:X25519' # mirasec:safe TLS-KEX-HYBRID-MLKEM
  ctx
end

def configurable(curves)
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.ecdh_curves = curves # mirasec:expect TLS-KEX-CONFIGURABLE
  ctx
end

def compare(ctx)
  ctx.groups == nil
end

def dh_params(ctx, params)
  ctx.tmp_dh = params # mirasec:expect DH
end
