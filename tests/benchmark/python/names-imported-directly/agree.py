from cryptography.hazmat.primitives.asymmetric.ec import ECDH, SECP256R1, generate_private_key


def shared(peer):
    mine = generate_private_key(SECP256R1())  # want: py-ec-keygen
    return mine.exchange(ECDH(), peer)  # want: py-ecdh-agree
