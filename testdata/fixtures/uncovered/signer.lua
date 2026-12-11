local openssl = require("openssl")

local key = openssl.pkey.new("rsa")
print(key:export())
