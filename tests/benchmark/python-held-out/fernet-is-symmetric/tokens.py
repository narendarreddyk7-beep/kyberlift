from cryptography.fernet import Fernet


# Fernet is AES-CBC with HMAC: symmetric, so nothing to report.
def seal(key, data):
    return Fernet(key).encrypt(data)
