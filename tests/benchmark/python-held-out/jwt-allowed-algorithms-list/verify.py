import jwt

ALLOWED = ["RS256", "HS256"]


def verify(token, key):
    return jwt.decode(token, key, algorithms=ALLOWED, audience="api")  # want: py-jwt-sign
