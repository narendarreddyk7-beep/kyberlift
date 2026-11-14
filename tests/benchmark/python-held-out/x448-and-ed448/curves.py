from cryptography.hazmat.primitives.asymmetric import ed448, x448


def keys():
    return x448.X448PrivateKey.generate(), ed448.Ed448PrivateKey.generate()  # want: py-x25519, py-ed25519
