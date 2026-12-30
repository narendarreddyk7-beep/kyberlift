from cryptography.hazmat.primitives.asymmetric.dh import generate_parameters


def params():
    return generate_parameters(generator=2, key_size=2048)  # want: py-dh
