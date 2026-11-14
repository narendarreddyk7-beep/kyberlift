from ecdsa import NIST256p, SigningKey


def make():
    return SigningKey.generate(curve=NIST256p)  # want: py-ecdsa-sign
