from cryptography.hazmat.primitives.asymmetric import ec


class Keys:
    curve = ec.SECP256R1()

    def make(self):
        return ec.generate_private_key(self.curve)  # want: py-ec-keygen
