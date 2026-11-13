from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


class Signer:
    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP384R1())  # want: py-ec-keygen

    def sign(self, data):
        return self._key.sign(data, ec.ECDSA(hashes.SHA384()))  # want: py-ecdsa-sign
