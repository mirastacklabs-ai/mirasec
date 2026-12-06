import hashlib

from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import rsa, ec  # mirasec:expect RSA,EC


def make_keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # mirasec:expect RSA
    signing = ec.generate_private_key(ec.SECP256R1())  # mirasec:expect EC
    return private, signing


def digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def encrypt(key: bytes, data: bytes):
    cipher = AES.new(key, AES.MODE_GCM)
    return cipher.encrypt_and_digest(data)
