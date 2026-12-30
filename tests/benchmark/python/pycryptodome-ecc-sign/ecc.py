from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS


def sign(data):
    key = ECC.generate(curve="P-384")  # want: py-ec-keygen
    return DSS.new(key, "fips-186-3").sign(SHA256.new(data))  # want: py-ecdsa-sign
