import ssl


def client():
    return ssl.create_default_context()  # mirasec:expect TLS-KEX-LIBRARY-DEFAULT
