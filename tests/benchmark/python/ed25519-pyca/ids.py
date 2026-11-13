from cryptography.hazmat.primitives.asymmetric import ed25519


def new_identity():
    return ed25519.Ed25519PrivateKey.generate()  # want: py-ed25519
