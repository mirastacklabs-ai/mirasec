import josepy as jose
from josepy import ES256, RS256


def default_alg(key_size):
    alg = RS256  # mirasec:expect RS256
    if key_size == 384:
        alg = ES256  # mirasec:expect ES256
    return alg


def client(key=None, alg: jose.JWASignature = jose.RS256):  # mirasec:expect RS256
    return key, alg


def account_key(rsa_key):
    return jose.JWKRSA(key=jose.ComparableRSAKey(rsa_key))  # mirasec:expect RSA


ALGS = ["PS384"]  # mirasec:expect PS384
HEADER = {"alg": "ES512"}  # mirasec:expect ES512
NOT_AN_ALG = "RS2560"
label = "RS256 is mentioned in this string only as text without quotes: RS256"
