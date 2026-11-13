from OpenSSL import crypto


def make():
    key = crypto.PKey()
    key.generate_key(crypto.TYPE_RSA, 2048)  # want: py-rsa-keygen
    return key
