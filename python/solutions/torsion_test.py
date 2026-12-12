from labkit.game import IDENTITY, L, decode_point, multiply_point


def adversary(oracle) -> int:
    view = oracle.message(None)
    return 0 if multiply_point(decode_point(view["B"]), L) == IDENTITY else 1
