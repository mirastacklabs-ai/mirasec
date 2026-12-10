require 'openssl'

def point(curve, bytes)
  OpenSSL::PKey::EC::Point.new( # mirasec:expect EC
    OpenSSL::PKey::EC::Group.new(curve), # mirasec:expect EC
    OpenSSL::BN.new(bytes, 2)
  )
end

def spki(point)
  OpenSSL::ASN1::ObjectId('id-ecPublicKey') # mirasec:expect EC
end
