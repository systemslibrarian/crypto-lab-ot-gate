def adversary(oracle) -> int:
    view = oracle.message(None)
    # TODO: inspect only the canonical public Edwards encodings A and B.
    _ = view["A"], view["B"]
    return 0
