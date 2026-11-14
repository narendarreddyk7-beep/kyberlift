import cryptography.hazmat.primitives.asymmetric.ed25519


def identity():
    return cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate()  # want: py-ed25519
