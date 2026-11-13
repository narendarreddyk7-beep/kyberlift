from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def keypair():
    private = X25519PrivateKey.generate()  # want: py-x25519
    return private, private.public_key()
