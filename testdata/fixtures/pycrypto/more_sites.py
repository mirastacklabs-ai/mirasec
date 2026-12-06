import argparse

import josepy as jose
import paramiko
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dh, ec
from OpenSSL import crypto
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key


def account_key(f, text):
    first = jose.JWK.load(f.read())  # mirasec:expect PRIVATE-KEY
    second = jose.JWK.json_loads(text)  # mirasec:expect PRIVATE-KEY
    return first, second


def csr_and_der(data):
    csr = x509.load_der_x509_csr(data)  # mirasec:expect X.509
    cert = x509.load_der_x509_certificate(data)  # mirasec:expect X.509
    return csr, cert


DEFAULT_CURVE = "secp384r1"  # mirasec:expect SECP384R1


def bare(bits):
    key = generate_private_key(public_exponent=65537, key_size=bits)  # mirasec:expect RSA
    return key


def verify(pub, sig, data, digest):
    pub.verify(sig, data, PKCS1v15(), digest)  # mirasec:expect RSA
    pub.verify(sig, data, ECDSA(hashes.SHA256()))  # mirasec:expect ECDSA


ALG = "EdDSA"  # mirasec:expect EDDSA


def ssh(path):
    rsa_key = paramiko.RSAKey.from_private_key_file(path)  # mirasec:expect RSA
    ecdsa_key = paramiko.ECDSAKey.generate()  # mirasec:expect ECDSA
    return rsa_key, ecdsa_key


def pyopenssl_key():
    pkey = crypto.PKey()
    pkey.generate_key(crypto.TYPE_RSA, 2048)  # mirasec:expect RSA
    return pkey


def dh_params():
    return dh.generate_parameters(generator=2, key_size=2048)  # mirasec:expect DH


def cli(parser: argparse.ArgumentParser, key_type):
    parser.add_argument("--key-type", choices=["rsa", "ecdsa"])
    if key_type == "ecdsa":
        return None
    return key_type


def negatives():
    """Docs mention ECDSA(key), PKCS1v15 padding and generate_private_key(x) only as text.

    :param alg: defaults to alg=RS256 for tests
    """
    x = 1  # was ECDSA(key) before, with PKCS1v15 padding
    y = 2  # see generate_private_key( for details
    return x, y
