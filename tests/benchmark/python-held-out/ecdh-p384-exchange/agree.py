from cryptography.hazmat.primitives.asymmetric import ec


def agree(peer_public):
    priv = ec.generate_private_key(ec.SECP384R1())  # want: py-ec-keygen
    return priv.exchange(ec.ECDH(), peer_public)  # want: py-ecdh-agree
