from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# AES-GCM is symmetric; nothing to report.
def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)
