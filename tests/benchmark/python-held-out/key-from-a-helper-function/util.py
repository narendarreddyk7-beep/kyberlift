from cryptography.hazmat.primitives import hashes, serialization


def load(pem):
    return serialization.load_pem_private_key(pem, password=None) # want: py-key-load


# The key type is whatever the PEM holds; nothing can be stated.
def sign(pem, data):
    return load(pem).sign(data, hashes.SHA256())
