import requests


def healthy():
    return requests.get("http://127.0.0.1:8080/healthz", timeout=2).ok
