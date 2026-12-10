require 'jwt'

DEFAULT_ALG = 'RS256' # mirasec:expect RS256
SIGNING = ["ES384", "PS512"] # mirasec:expect ES384,PS512
token = JWT.encode(payload, key, 'ES256K') # mirasec:expect ES256K
HEADER = { alg: "EdDSA" } # mirasec:expect EDDSA
CURVE = 'P-384' # mirasec:expect P-384
CURVES = %w[a b].freeze
NOT_AN_ALG = 'RS2560'
MESSAGE = "RS256 is only mentioned as text"
HMAC_ALG = 'HS256'
KTY = 'EC'
