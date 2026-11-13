import jwt


# HMAC is symmetric; nothing here is quantum-vulnerable in the Shor sense.
def issue(claims, secret):
    return jwt.encode(claims, secret, algorithm="HS256")
