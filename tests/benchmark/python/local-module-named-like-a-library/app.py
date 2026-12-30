from .vendor import jwt


# The project's own module happens to be called jwt.
def issue(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")
