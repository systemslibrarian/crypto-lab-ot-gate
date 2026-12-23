import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createOtChallenge, type OtChallengeMode } from './challenge/ot-game';
import { withReading } from './reading';

export const PYTHON_STARTER = `def adversary(oracle) -> int:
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
`;

export const TORSION_SOLUTION = `# Curve: -x^2 + y^2 = 1 + D*x^2*y^2 mod P.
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
`;

const pythonApiHint =
  'Write def adversary(oracle) -> int that returns 0 or 1. Call view = oracle.message(None) once. view["A"] and view["B"] are the 32-byte encodings (bytes) of the sender\'s point A and the receiver\'s point B, and view["mode"] names the exercise. You never see the choice bit or the secret numbers a and r.';

function exercise(mode: OtChallengeMode): StudentExercise<0 | 1> {
  const honest = mode === 'honest';
  return {
    id: mode,
    label: honest ? 'Honest sender: A in the prime-order subgroup' : 'Malicious sender: small-order point A',
    description: honest
      ? 'The sender follows the protocol: A = aG. Guess the receiver\'s choice from A and B.'
      : 'The sender cheats: A is a fixed point of order 8, outside the prime-order subgroup. The receiver does not check A. Guess the receiver\'s choice from A and B.',
    inputHint: honest
      ? 'Every game draws a new fair choice bit, a new secret receiver number r and a new secret sender number a.'
      : 'Every game draws a new fair choice bit and a new secret receiver number r. A is the same point in every game.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. await oracle.message(null) may be called once and returns mode and the 32-byte encodings of A and B.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success rate is the share of games in which your guess equals the receiver\'s choice. Signed advantage is 2 × success rate − 1: 0 means no better than a coin flip, 1 means always right. Its interval is the Wilson 95% interval for the success rate, put on the same scale.',
    },
    card: withReading('challenge', {
      construction: honest
        ? 'Simplest OT on Edwards25519. The sender\'s point A = aG is in the prime-order subgroup.'
        : 'The same receiver. A malicious sender sends a fixed point T of order 8 as A.',
      game:
        'A fair hidden bit is the receiver\'s choice. message(None) gives you only the public points A and B. Your program returns its guess, 0 or 1.',
      budget:
        'One message(None) call per game, and at most 4 seconds per game. Breaking a rule ends the batch as an error, never as a loss.',
      predict: honest
        ? 'Every B here is in the prime-order subgroup. Can any program be right in more than half of the games?'
        : 'What changes in B when the receiver adds a point that is outside the prime-order subgroup? What success rate can a program reach?',
    }),
    starter: 'async function attack(oracle) {\n  const view = await oracle.message(null);\n  void view.A; void view.B;\n  return 0;\n}',
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: 'async function attack(oracle) {\n  await oracle.message(null);\n  return 0;\n}',
      pythonSource: TORSION_SOLUTION,
      title: honest ? 'The subgroup test against an honest sender' : 'Test whether B is in the prime-order subgroup',
      prediction: honest
        ? 'Success rate 50% and signed advantage 0: the test always answers 0.'
        : 'Success rate 100% and signed advantage 1.',
      explanation: honest
        ? 'With an honest sender, A and rG are both in the prime-order subgroup, so B is in it for both choices. The test always answers 0 and is right only when the receiver chose 0, in half of the games. No program does better: r is uniformly random, so rG and A + rG are both uniformly random points of the subgroup, and B has the same distribution for both choices.'
        : 'If the receiver chose 0, B = rG is in the subgroup, so L·B is the identity (0, 1). If it chose 1, B = T + rG, so L·B = L·T = 5T: T has order 8 and L leaves remainder 5 when divided by 8. 5T is not the identity, so the test is right in every game. The fix belongs to the receiver: before it uses A, it must check that A is in the prime-order subgroup. The honest exercise shows the same test failing when A is a valid point.',
    },
    createGame: () => createOtChallenge(mode),
  };
}

export const otExercises: readonly StudentExercise<0 | 1>[] = [
  exercise('honest'),
  exercise('malicious-sender'),
];

export function mountOtChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: otExercises,
    kind: 'Distinguish',
    level: 'Advanced',
    goal: 'Write a Python program that guesses the receiver\'s choice bit from the points A and B, and measure how often it is right.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'In oblivious transfer, the sender must not learn which message the receiver chose. Here you play the sender: you see the points A and B and guess the choice bit. First try an honest sender, whose A is a valid point: here no program does better than a coin flip. Then try a malicious sender whose A is a bad point outside the prime-order subgroup, and find the test that shows the choice.',
    rules:
      'Every game draws a new fair choice bit and new secret numbers. Your program may call oracle.message(None) once and must return 0 or 1. A second call, any other argument, an answer other than 0 or 1, an error, or more than 4 seconds in one game ends the batch as an error.',
    worlds: [
      { label: 'b = 0', title: 'Receiver chose message 0', description: 'The receiver sends B = rG. Here r is its secret number and G is the base point.' },
      { label: 'b = 1', title: 'Receiver chose message 1', description: 'The receiver sends B = A + rG.' },
    ],
    runtimeHint:
      'In the browser, Python runs in a separate worker. A game that takes longer than 4 seconds is stopped, and the next Run starts a new worker and new games. The downloaded kit runs Python with your local account’s permissions. Run only your own or trusted Python files.',
    traceHint:
      'The record shows your one message call. It shows the choice bit only after your program has returned its guess.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 200,
    pythonKit: { href: 'ot-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ot-gate-choice-distinguishing-experiment.json',
  });
  panel.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
    link.setAttribute('aria-describedby', 'student-runtime-help');
  });
}
