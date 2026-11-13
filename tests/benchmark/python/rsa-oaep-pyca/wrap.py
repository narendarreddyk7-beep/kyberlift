from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


def wrap(public_key, secret):
    mgf = padding.MGF1(hashes.SHA256())
    oaep = padding.OAEP(mgf=mgf, algorithm=hashes.SHA256(), label=None)  # want: py-rsa-encrypt
    return public_key.encrypt(secret, oaep)
