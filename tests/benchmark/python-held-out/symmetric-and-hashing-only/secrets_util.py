import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet


def token():
    return secrets.token_urlsafe(32)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def seal(key, data):
    return Fernet(key).encrypt(data)
