def adversary(oracle) -> int:
    view = oracle.message(None)  # once per game
    A = view["A"]  # sender's point: 32 bytes
    B = view["B"]  # receiver's point: 32 bytes
    # A point: 32 bytes, little-endian.
    # Low 255 bits: y. Top bit: lowest bit of x.
    # Curve: -x^2 + y^2 = 1 + D*x^2*y^2 mod P.
    P = 2**255 - 19
    D = (-121665 * pow(121666, -1, P)) % P
    # TODO: from A and B, decide whether the
    # receiver chose 0 or 1.
    return 0
