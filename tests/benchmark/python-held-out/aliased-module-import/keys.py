from cryptography.hazmat.primitives.asymmetric import rsa as _rsa


def make():
    return _rsa.generate_private_key(public_exponent=65537, key_size=4096)  # want: py-rsa-keygen
