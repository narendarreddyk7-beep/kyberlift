from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


def make():
    return RSA.generate(2048)  # want: py-rsa-keygen


def seal(key, data):
    return PKCS1_OAEP.new(key).encrypt(data)  # want: py-rsa-encrypt


def signer(key):
    return pkcs1_15.new(key)  # want: py-rsa-sign
