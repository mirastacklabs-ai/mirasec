from cryptography.hazmat.primitives.asymmetric import ec, rsa


def test_keys():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # mirasec:expect RSA scope=test
    curve = None
    other = ec.generate_private_key(curve)  # mirasec:expect EC scope=test
    return key, other
