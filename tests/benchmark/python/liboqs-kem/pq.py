import oqs


def encapsulate(public_key):
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:  # want: py-pq-library
        return kem.encap_secret(public_key)
