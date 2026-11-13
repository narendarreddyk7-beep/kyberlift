import jwt


def issue(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")  # want: py-jwt-sign


def check(token, key):
    return jwt.decode(token, key, algorithms=["RS256", "ES256"])  # want: py-jwt-sign, py-jwt-sign
