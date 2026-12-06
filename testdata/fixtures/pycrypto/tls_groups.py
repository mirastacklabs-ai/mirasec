import ssl


def server():
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("prime256v1")  # mirasec:expect TLS-KEX-CLASSICAL,PRIME256V1
    return ctx
