from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_BITS = 3072


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # want: py-rsa-keygen


def unwrap(key, ct):
    return key.decrypt(ct, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # want: py-rsa-encrypt
