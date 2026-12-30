from ecdsa import NIST384p, SigningKey


def new_key():
    sk = SigningKey.generate(curve=NIST384p)  # want: py-ecdsa-sign
    return sk.to_pem()
