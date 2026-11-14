"""Signs invoices and wraps the per-invoice data key."""

import ssl

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def wrap_data_key(public_key, data_key: bytes) -> bytes:
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return public_key.encrypt(data_key, oaep)


def receipt_token(claims: dict, private_key) -> str:
    return jwt.encode(claims, private_key, algorithm="ES256")


def bank_connection() -> ssl.SSLContext:
    return ssl.create_default_context()
