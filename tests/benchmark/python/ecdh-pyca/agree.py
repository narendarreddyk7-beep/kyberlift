from cryptography.hazmat.primitives.asymmetric import ec


def shared(peer_public):
    private = ec.generate_private_key(ec.SECP256R1())  # want: py-ec-keygen
    return private.exchange(ec.ECDH(), peer_public)  # want: py-ecdh-agree
