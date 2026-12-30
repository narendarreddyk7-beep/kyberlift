from jwt import PyJWT


def issue(claims, key):
    return PyJWT().encode(claims, key, algorithm="PS256")  # want: py-jwt-sign
