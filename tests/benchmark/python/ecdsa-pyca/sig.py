from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes


def sign(key, data):
    return key.sign(data, ec.ECDSA(hashes.SHA256()))  # want: py-ecdsa-sign
