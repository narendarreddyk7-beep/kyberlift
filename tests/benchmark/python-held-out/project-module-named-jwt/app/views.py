from . import jwt


def login(user, key):
    return jwt.encode({"sub": user}, key, algorithm="RS256")
