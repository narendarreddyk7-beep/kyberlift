import paramiko


def key(path):
    return paramiko.RSAKey.from_private_key_file(path)  # want: py-ssh-key
