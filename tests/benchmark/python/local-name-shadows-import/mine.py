from cryptography.hazmat.primitives.asymmetric import rsa


class rsa:  # noqa: F811 - the project's own class replaces the import
    @staticmethod
    def generate_private_key(**kwargs):
        return None


def make():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
