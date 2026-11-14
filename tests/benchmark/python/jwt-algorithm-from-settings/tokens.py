import jwt

from . import settings


# The algorithm is configuration; nothing can be stated from this file.
def issue(claims, key):
    return jwt.encode(claims, key, algorithm=settings.JWT_ALGORITHM)
