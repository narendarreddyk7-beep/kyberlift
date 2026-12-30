def encode(claims, key, algorithm="none"):
    return f"{claims}.{algorithm}"
