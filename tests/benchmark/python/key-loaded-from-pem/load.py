from cryptography.hazmat.primitives import hashes, serialization


# The key type is whatever the PEM file holds; the source does not say.
def sign(pem, data):
    key = serialization.load_pem_private_key(pem, password=None) # want: py-key-load
    return key.sign(data, hashes.SHA256())
