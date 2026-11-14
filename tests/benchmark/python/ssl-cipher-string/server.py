import ssl


def context():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)  # want: py-tls-context
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")  # want: py-tls-ciphers
    return ctx
