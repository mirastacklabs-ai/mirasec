# Lines that list a classical curve next to a hybrid group carry the curve site too (R10); the hybrid-only list is on the `groups` line below.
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
  ctx.groups = ['X25519MLKEM768', 'X25519'] # mirasec:expect X25519
  ctx
end

def classical_array
  context = OpenSSL::SSL::SSLContext.new
  context.ecdh_curves = ["X25519", "P-256"] # mirasec:expect TLS-KEX-CLASSICAL,X25519,P-256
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

def hybrid_with_curve_name
  ctx.groups = ['X25519MLKEM768', 'prime256v1'] # mirasec:expect PRIME256V1
end

def lowercase_words
  ctx.ecdh_curves = %w[x25519 prime256v1] # mirasec:expect TLS-KEX-CLASSICAL
end

def no_guard_for_ecdh_curves
  @listener.ecdh_curves = ['X25519MLKEM768', 'X25519'] # mirasec:expect X25519
end

def options_hash
  { ssl: { ecdh_curves: ['X25519MLKEM768', 'X25519'] } } # mirasec:expect X25519
end

def options_classical
  { ssl: { ecdh_curves: 'X25519:P-256' } } # mirasec:expect TLS-KEX-CLASSICAL
end

def options_rocket(curves)
  { :ecdh_curves => curves } # mirasec:expect TLS-KEX-CONFIGURABLE
end

def classical_curve_list
  ctx.ecdh_curves = ['prime256v1', 'secp384r1'] # mirasec:expect TLS-KEX-CLASSICAL,PRIME256V1,SECP384R1
end
