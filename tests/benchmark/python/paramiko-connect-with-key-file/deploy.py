import paramiko


def connect(host, key_path):
    client = paramiko.SSHClient()
    client.connect(host, username="deploy", key_filename=key_path)  # want: py-ssh-publickey-auth
    return client
