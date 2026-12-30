from nacl.signing import SigningKey


def keypair():
    sk = SigningKey.generate()  # want: py-ed25519
    return sk, sk.verify_key
