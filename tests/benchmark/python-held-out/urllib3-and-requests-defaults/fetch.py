import requests


# requests builds its TLS context inside urllib3; the source does not show the groups.
def fetch(url):
    return requests.get(url, timeout=10)  # want: py-tls-context
