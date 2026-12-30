import ssl

import requests
from requests.adapters import HTTPAdapter


class TLSAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        ctx = ssl.create_default_context()  # want: py-tls-context
        ctx.set_ciphers("ECDHE+AESGCM")  # want: py-tls-ciphers
        kwargs["ssl_context"] = ctx
        return super().init_poolmanager(*args, **kwargs)


def session():
    s = requests.Session()  # want: py-tls-context
    s.mount("https://", TLSAdapter())
    return s
