import jwt


class Settings:
    JWT_ALGORITHM = "RS256"


def issue(claims, private_key):
    return jwt.encode(claims, private_key, algorithm=Settings.JWT_ALGORITHM)  # want: py-jwt-sign
