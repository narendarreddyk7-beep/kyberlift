from nacl.public import Box, PrivateKey


def channel(peer_public):
    mine = PrivateKey.generate()  # want: py-nacl-box
    return Box(mine, peer_public)  # want: py-nacl-box
