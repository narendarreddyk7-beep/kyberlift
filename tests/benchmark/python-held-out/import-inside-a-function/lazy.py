def make():
    from Crypto.PublicKey import ECC

    return ECC.generate(curve="P-256")  # want: py-ec-keygen
