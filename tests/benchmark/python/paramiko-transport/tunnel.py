import paramiko


def tunnel(sock, key):
    transport = paramiko.Transport(sock)
    transport.connect(username="deploy", pkey=key)  # want: py-ssh-publickey-auth
    return transport
