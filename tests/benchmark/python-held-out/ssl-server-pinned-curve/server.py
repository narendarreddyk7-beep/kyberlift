import ssl


def server_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # want: py-tls-context
    ctx.load_cert_chain(cert, key)
    ctx.set_ecdh_curve("prime256v1")  # want: py-tls-ecdh-curve
    return ctx
