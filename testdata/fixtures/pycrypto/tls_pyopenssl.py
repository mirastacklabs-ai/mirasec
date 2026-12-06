from OpenSSL import SSL, crypto


def make_context(cert_path, key_path):
    context = SSL.Context(SSL.TLS_METHOD)  # mirasec:expect TLS-KEX-LIBRARY-DEFAULT
    context.use_certificate_file(cert_path)  # mirasec:expect X.509
    context.use_privatekey_file(key_path)  # mirasec:expect PRIVATE-KEY
    return context


def load(pem):
    return crypto.load_privatekey(crypto.FILETYPE_PEM, pem)  # mirasec:expect PRIVATE-KEY
