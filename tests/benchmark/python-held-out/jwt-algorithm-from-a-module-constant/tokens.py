import jwt

ALGORITHM = "RS512"


def issue(claims, key):
    return jwt.encode(claims, key, algorithm=ALGORITHM)  # want: py-jwt-sign
