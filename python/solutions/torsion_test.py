# Curve: -x^2 + y^2 = 1 + D*x^2*y^2 mod P.
P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)  # sqrt(-1)
# L: order of the prime-order subgroup.
# L*Q is (0, 1) exactly when Q is in it.
L = 2**252 + 27742317777372353535851937790883648493

def decode(point_bytes):
    # Low 255 bits: y. Top bit: lowest bit of x.
    encoded = int.from_bytes(point_bytes, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    y2 = y * y % P
    x2 = (y2 - 1) * pow(D * y2 + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)  # sqrt(x2)
    if x * x % P != x2:
        x = x * I % P
    if x & 1 != sign:
        x = P - x
    return x, y

def add(left, right):
    # Edwards addition; (0, 1) is the identity
    x1, y1 = left
    x2, y2 = right
    product = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * pow(1 + product, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - product, P - 2, P) % P
    return x3, y3

def multiply(point, scalar):
    # double and add: scalar * point
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result

def adversary(oracle) -> int:
    view = oracle.message(None)
    # b = 0: B = rG, so L*B = (0, 1).
    # b = 1: B = A + rG keeps the part of A
    # that is outside the subgroup.
    return 0 if multiply(decode(view["B"]), L) == (0, 1) else 1
