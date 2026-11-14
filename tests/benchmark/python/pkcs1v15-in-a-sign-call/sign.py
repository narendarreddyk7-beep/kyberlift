from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


# The padding alone is ambiguous, but it is passed straight to sign().
def sign(key, data):
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # want: py-rsa-sign
