from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def sign(pem, message):
    key = serialization.load_pem_private_key(pem, password=None)  # want: py-key-load
    return key.sign(message, padding.PKCS1v15(), hashes.SHA256())  # want: py-rsa-sign
