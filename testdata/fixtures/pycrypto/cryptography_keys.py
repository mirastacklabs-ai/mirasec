import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def make_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # mirasec:expect RSA
    dsa_key = dsa.generate_private_key(key_size=2048)  # mirasec:expect DSA
    ed_key = Ed25519PrivateKey.generate()  # mirasec:expect Ed25519
    curve = ec.SECP384R1()  # mirasec:expect SECP384R1
    ec_key = ec.generate_private_key(curve)  # mirasec:expect EC
    return rsa_key, dsa_key, ed_key, ec_key


def sign(key, data):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)  # mirasec:expect RSA-PSS
    return key.sign(data, pss, hashes.SHA256())


def encrypt(pub, data):
    return pub.encrypt(data, padding.OAEP(mgf=None, algorithm=None, label=None))  # mirasec:expect RSA-OAEP


def legacy(pub, sig, data):
    pub.verify(sig, data, padding.PKCS1v15(), None)  # mirasec:expect RSA


def ecdsa_sign(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))  # mirasec:expect ECDSA


def load(pem, cert_pem, csr_pem, pub_pem):
    key = serialization.load_pem_private_key(pem, password=None)  # mirasec:expect PRIVATE-KEY
    pub = serialization.load_pem_public_key(pub_pem)  # mirasec:expect PUBLIC-KEY
    cert = x509.load_pem_x509_certificate(cert_pem)  # mirasec:expect X.509
    csr = x509.load_pem_x509_csr(csr_pem)  # mirasec:expect X.509
    return key, pub, cert, csr


def build_csr():
    return x509.CertificateSigningRequestBuilder()  # mirasec:expect X.509


def build_cert():
    return x509.CertificateBuilder()  # mirasec:expect X.509


def is_rsa(key):
    return isinstance(key, rsa.RSAPrivateKey)


def is_ec(key):
    return isinstance(key, ec.EllipticCurvePrivateKey)


# rsa.generate_private_key() in a comment is not a site
def digest(data):
    return hashlib.sha256(data).hexdigest()
