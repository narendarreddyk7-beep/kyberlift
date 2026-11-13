# No cryptography here: local functions that share names with crypto APIs.
def generate_private_key(seed):
    return seed * 2


class Box:
    def __init__(self, w, h):
        self.area = w * h


def run():
    return generate_private_key(3), Box(2, 3).area
