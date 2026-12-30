import paramiko


def open_tunnel(host, user, key_path):
    transport = paramiko.Transport((host, 22))
    transport.start_client()
    transport.auth_publickey(user, paramiko.Ed25519Key.from_private_key_file(key_path))  # want: py-ssh-publickey-auth, py-ssh-key
    return transport
