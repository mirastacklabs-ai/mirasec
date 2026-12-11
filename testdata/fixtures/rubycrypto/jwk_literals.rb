require 'jwt'

JWK = JWT::JWK.new(kty: 'OKP', crv: 'X25519') # mirasec:expect X25519
HASH = { "crv" => "X25519" } # mirasec:expect X25519
HASH_448 = { crv: 'X448' } # mirasec:expect X448
SAME = curve == 'X25519' # mirasec:expect X25519

def pick(crv)
  case crv
  when 'X448' then 1 # mirasec:expect X448
  end
end

def raw(bytes)
  OpenSSL::PKey.new_raw_private_key("x25519", bytes) # mirasec:expect X25519
end

def raw_public(bytes)
  OpenSSL::PKey.new_raw_public_key('ED25519', bytes) # mirasec:expect ED25519
end

def raw_upper(bytes)
  PKey.new_raw_private_key("X448", bytes) # mirasec:expect X448
end

LIST = ['P-256', 'P-384'] # mirasec:expect P-256,P-384
CHECK = SUPPORTED.include?('P-521') # mirasec:expect P-521
CALL = lookup('P-384') # mirasec:expect P-384
SECOND = [name, 'P-256'] # mirasec:expect P-256
CRV = { crv: 'P-521' } # mirasec:expect P-521
EQ = crv == 'P-256' # mirasec:expect P-256
NOT_A_CURVE = 'P-2560'

def pick_up(names)
  names.each_with_object({}) { |n, h| h[n] = "P-256" } # mirasec:expect P-256
end

def with_curve_arg
  with_curve("X25519") # mirasec:expect X25519
end

def hash_value(items)
  items.fetch_values('x', crv: 'P-384') # mirasec:expect P-384
end
