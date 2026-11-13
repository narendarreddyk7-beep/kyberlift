from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes


def make():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)  # want: py-rsa-keygen


def sign(key, data):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)  # want: py-rsa-sign
    return key.sign(data, pss, hashes.SHA256())
