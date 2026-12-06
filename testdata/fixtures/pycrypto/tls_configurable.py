import ssl


def server(curve_name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ecdh_curve(curve_name)  # mirasec:expect TLS-KEX-CONFIGURABLE
    return ctx
