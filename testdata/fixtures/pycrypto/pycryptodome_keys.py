from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pkcs1_15, pss


def make():
    key = RSA.generate(3072)  # mirasec:expect RSA
    ecc = ECC.generate(curve="P-256")  # mirasec:expect EC
    return key, ecc


def sign(key, h):
    return pkcs1_15.new(key).sign(h)  # mirasec:expect RSA


def sign_pss(key, h):
    return pss.new(key).sign(h)  # mirasec:expect RSA-PSS


def encrypt(key, data):
    return PKCS1_OAEP.new(key).encrypt(data)  # mirasec:expect RSA-OAEP
