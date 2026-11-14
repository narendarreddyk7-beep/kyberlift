try:
    from Cryptodome.PublicKey import RSA
except ImportError:
    from Crypto.PublicKey import RSA


def make():
    return RSA.generate(3072)  # want: py-rsa-keygen
