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

def hybrid_array
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.groups = ['X25519MLKEM768', 'X25519'] # mirasec:safe TLS-KEX-HYBRID-MLKEM
  ctx
end

def classical_array
  context = OpenSSL::SSL::SSLContext.new
  context.ecdh_curves = ["X25519", "P-256"] # mirasec:expect TLS-KEX-CLASSICAL
  context
end

def percent_words
  @ssl_context.ecdh_curves = %w[X25519MLKEM768 X25519] # mirasec:safe TLS-KEX-HYBRID-MLKEM
end

def percent_words_classical
  ctx.groups = %w[X25519 P-384] # mirasec:expect TLS-KEX-CLASSICAL
end

def params(ctx)
  ctx.set_params(ecdh_curves: "X25519:P-256") # mirasec:expect TLS-KEX-CLASSICAL
  ctx.set_params(ecdh_curves: %w[X25519MLKEM768 X25519]) # mirasec:safe TLS-KEX-HYBRID-MLKEM
end

def not_tls(report, names)
  report.groups = names
  report.groups = [first, second]
end

def compare(ctx)
  ctx.groups == nil
end

def dh_params(ctx, params)
  ctx.tmp_dh = params # mirasec:expect DH
end
