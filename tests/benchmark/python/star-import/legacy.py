from Crypto.PublicKey.RSA import *  # noqa: F403


def make():
    return generate(2048)  # noqa: F405  # want: py-rsa-keygen
