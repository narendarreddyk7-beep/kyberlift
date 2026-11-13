import hashlib
import hmac


# Hashes and HMAC are not broken by Shor's algorithm; nothing to report.
def tag(key, data):
    return hmac.new(key, data, hashlib.sha256).hexdigest()
