"""Dependency-free mirror of the OT Gate distinguishing experiment."""

import secrets

P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
L = 2**252 + 27742317777372353535851937790883648493
BASE = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)
IDENTITY = (0, 1)
TORSION_BYTES = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
MODES = ("honest", "malicious-sender")


class GameError(Exception):
    """A fail-closed game-contract violation."""


def decode_point(point_bytes):
    if type(point_bytes) is not bytes or len(point_bytes) != 32:
        raise GameError("An Edwards point must be exactly 32 bytes.")
    encoded = int.from_bytes(point_bytes, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= P:
        raise GameError("The Edwards point encoding is not canonical.")
    y2 = y * y % P
    x2 = (y2 - 1) * pow(D * y2 + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * I % P
    if x * x % P != x2:
        raise GameError("The bytes do not encode an Edwards point.")
    if x & 1 != sign:
        x = P - x
    return x, y


def encode_point(point):
    x, y = point
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def add_points(left, right):
    x1, y1 = left
    x2, y2 = right
    product = D * x1 * x2 * y1 * y2 % P
    return (
        (x1 * y2 + y1 * x2) * pow(1 + product, P - 2, P) % P,
        (y1 * y2 + x1 * x2) * pow(1 - product, P - 2, P) % P,
    )


def _extended(point):
    x, y = point
    return x, y, 1, x * y % P


def _affine(point):
    x, y, z, _ = point
    inverse = pow(z, P - 2, P)
    return x * inverse % P, y * inverse % P


def _add_extended(left, right):
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    d = 2 * z1 * z2 % P
    e = b - a
    f = d - c
    g = d + c
    h = b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _double_extended(point):
    x, y, z, _ = point
    a = x * x % P
    b = y * y % P
    c = 2 * z * z % P
    d = -a
    e = (x + y) * (x + y) - a - b
    g = d + b
    f = g - c
    h = d - b
    return e * f % P, g * h % P, f * g % P, e * h % P


def multiply_point(point, scalar):
    if type(scalar) is not int or scalar < 0:
        raise GameError("A point multiplier must be a nonnegative integer.")
    result = _extended(IDENTITY)
    addend = _extended(point)
    while scalar:
        if scalar & 1:
            result = _add_extended(result, addend)
        addend = _double_extended(addend)
        scalar >>= 1
    return _affine(result)


TORSION = decode_point(TORSION_BYTES)


def build_message_view(mode, bit, sender_scalar, receiver_scalar):
    if mode not in MODES:
        raise GameError("Unknown OT Challenge mode.")
    if type(bit) is not int or bit not in (0, 1):
        raise GameError("The hidden choice must be 0 or 1.")
    if type(sender_scalar) is not int or not 1 <= sender_scalar < L:
        raise GameError("The sender scalar must be a nonzero Ed25519 subgroup scalar.")
    if type(receiver_scalar) is not int or not 0 <= receiver_scalar < L:
        raise GameError("The receiver scalar must be in the Ed25519 prime-order field.")
    a_point = multiply_point(BASE, sender_scalar) if mode == "honest" else TORSION
    r_point = multiply_point(BASE, receiver_scalar)
    b_point = r_point if bit == 0 else add_points(a_point, r_point)
    return {"mode": mode, "A": encode_point(a_point), "B": encode_point(b_point)}


class OTGame:
    """One fresh fair-bit game with one immutable public message view."""

    def __init__(self, mode="honest", bit=None, sender_scalar=None, receiver_scalar=None):
        if mode not in MODES:
            raise GameError("Unknown OT Challenge mode.")
        self.mode = mode
        self.bit = secrets.randbelow(2) if bit is None else bit
        sender_scalar = secrets.randbelow(L - 1) + 1 if sender_scalar is None else sender_scalar
        receiver_scalar = secrets.randbelow(L) if receiver_scalar is None else receiver_scalar
        self._view = build_message_view(mode, self.bit, sender_scalar, receiver_scalar)
        self._queried = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def message(self, argument):
        self._check_open()
        if argument is not None:
            self._fail(GameError("Call message(None)."))
        if self._queried:
            self._fail(GameError("This game allows one message(None) call."))
        self._queried = True
        return dict(self._view)

    def finish(self, answer):
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError("adversary(oracle) must return the integer 0 or 1."))
        self._closed = True
        return answer == self.bit


def fixture_view(case):
    """Independently reproduce one shared deterministic browser/Python fixture."""
    view = build_message_view(
        case["mode"], case["bit"], int(case["sender_scalar"]), int(case["receiver_scalar"])
    )
    return {"mode": view["mode"], "A": view["A"].hex(), "B": view["B"].hex()}
