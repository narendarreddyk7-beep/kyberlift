from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def shared_secret(peer):
    priv = X25519PrivateKey.generate()  # want: py-x25519
    return priv.exchange(peer), priv.public_key()
