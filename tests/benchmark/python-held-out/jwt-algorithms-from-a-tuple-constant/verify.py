import jwt

ACCEPTED = ("ES256", "EdDSA")


def check(token, key):
    return jwt.decode(token, key, algorithms=ACCEPTED)  # want: py-jwt-sign, py-jwt-sign
