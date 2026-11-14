from cryptography.hazmat.primitives.asymmetric import ec

new_key = ec.generate_private_key


def make():
    return new_key(ec.SECP256R1())  # want: py-ec-keygen
