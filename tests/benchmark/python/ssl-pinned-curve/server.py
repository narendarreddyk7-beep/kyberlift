import ssl


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # want: py-tls-context
    ctx.set_ecdh_curve("prime256v1")  # want: py-tls-ecdh-curve
    return ctx
