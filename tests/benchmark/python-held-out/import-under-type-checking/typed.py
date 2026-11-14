from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric import rsa

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey


def make() -> "RSAPrivateKey":
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # want: py-rsa-keygen
