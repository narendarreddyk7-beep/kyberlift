from paramiko import AutoAddPolicy, SSHClient


def run(host, user, key_path, command):
    client = SSHClient()
    client.set_missing_host_key_policy(AutoAddPolicy())
    client.connect(host, username=user, key_filename=key_path)  # want: py-ssh-publickey-auth
    _, out, _ = client.exec_command(command)
    return out.read()
