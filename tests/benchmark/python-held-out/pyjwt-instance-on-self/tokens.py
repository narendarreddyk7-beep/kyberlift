import jwt


class TokenService:
    def __init__(self, key):
        self._key = key
        self._jwt = jwt.PyJWT()

    def issue(self, claims):
        return self._jwt.encode(claims, self._key, algorithm="ES384")  # want: py-jwt-sign
