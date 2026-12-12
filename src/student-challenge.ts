import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createOtChallenge, type OtChallengeMode } from './challenge/ot-game';
import { withReading } from './reading';

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    view = oracle.message(None)
    # TODO: inspect only the canonical public Edwards encodings A and B.
    _ = view["A"], view["B"]
    return 0
`;

export const HONEST_BASELINE = `def adversary(oracle) -> int:
    oracle.message(None)
    return 0
`;

export const TORSION_SOLUTION = `P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)
L = 2**252 + 27742317777372353535851937790883648493

def decode(point_bytes):
    encoded = int.from_bytes(point_bytes, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    y2 = y * y % P
    x2 = (y2 - 1) * pow(D * y2 + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * I % P
    if x & 1 != sign:
        x = P - x
    return x, y

def add(left, right):
    x1, y1 = left
    x2, y2 = right
    product = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + y1 * x2) * pow(1 + product, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - product, P - 2, P) % P
    return x3, y3

def multiply(point, scalar):
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result

def adversary(oracle) -> int:
    view = oracle.message(None)
    return 0 if multiply(decode(view["B"]), L) == (0, 1) else 1
`;

const pythonApiHint =
  'def adversary(oracle) -> int returns exactly 0 or 1. oracle.message(None) may be called once and returns mode plus A and B as canonical 32-byte Edwards25519 encodings. It does not return the receiver scalar, sender scalar, hidden bit, keys, messages, ciphertexts or random state.';

function exercise(mode: OtChallengeMode): StudentExercise<0 | 1> {
  const honest = mode === 'honest';
  return {
    id: mode,
    label: honest ? 'Honest prime-subgroup sender' : 'Malicious torsion sender',
    description: honest
      ? 'Guess the receiver choice from the public sender and receiver points in the declared honest group model.'
      : 'Detect the receiver choice when a malicious sender substitutes a pure torsion point for A.',
    inputHint:
      'Every independent trial samples a fresh fair choice bit and a fresh receiver scalar. Honest mode also samples a fresh nonzero sender scalar.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. await oracle.message(null) may be called once and returns mode plus canonical 32-byte Edwards encodings A and B.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success is the fraction of correct hidden-choice guesses. Signed advantage is twice that rate minus one, with the Wilson success interval transformed to the same scale.',
    },
    card: withReading('challenge', {
      construction: honest ? 'Simplest OT in the honest prime-subgroup model' : 'Deliberately invalid malicious-sender point',
      game:
        'A fair hidden bit is the receiver choice. The oracle returns only public A and B encodings; your Python program guesses the bit.',
      budget:
        'One immutable message(None) call per game. A malformed or repeated call, wrong return type, exception or timeout ends the batch as an error.',
      predict: honest
        ? 'Every information-theoretic function of B has success probability 1/2 in this declared model; a constant-bit control has signed advantage 0.'
        : 'The subgroup/torsion test succeeds exactly, for success probability 1 and signed advantage 1.',
    }),
    starter: 'async function attack(oracle) {\n  const view = await oracle.message(null);\n  void view.A; void view.B;\n  return 0;\n}',
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: 'async function attack(oracle) {\n  await oracle.message(null);\n  return 0;\n}',
      pythonSource: honest ? HONEST_BASELINE : TORSION_SOLUTION,
      title: honest ? 'Use the fair-bit baseline' : 'Test whether B is in the prime-order subgroup',
      prediction: honest ? 'Success probability 1/2 and signed advantage 0.' : 'Exact success 1 and signed advantage 1.',
      explanation: honest
        ? 'For prime-subgroup A and uniform r, adding A permutes the subgroup, so rG and A+rG have the same distribution. The constant guess is a negative control rather than a claimed attack.'
        : 'When the hidden bit is zero, B is rG and multiplying it by the subgroup order gives the identity. When the bit is one, B also carries the sender’s nonzero torsion component, so the same multiplication is not the identity.',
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
    goal: 'Write a Python distinguisher and measure when the public receiver point hides—or reveals—the choice bit.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'Take the sender’s view of one OT message exchange and decide which message the receiver selected. Start with a valid prime-subgroup sender point, where the public message should not help. Then try the deliberately invalid sender point to see why group validation belongs in the protocol boundary.',
    rules:
      'Each independent game samples a fair receiver choice and fresh scalar state. Call message once with None, inspect only canonical public A and B encodings, and return integer 0 or 1. Secrets, keys, messages, ciphertexts and random state never cross the oracle bridge.',
    worlds: [
      { label: 'b = 0', title: 'Receiver chose message zero', description: 'The receiver sends B = rG.' },
      { label: 'b = 1', title: 'Receiver chose message one', description: 'The receiver sends B = A + rG.' },
    ],
    runtimeHint:
      'Python runs in a dedicated worker with an external deadline. A timeout terminates that worker; a later Run starts a clean worker and fresh games.',
    traceHint:
      'The transcript records only that one public message pair was returned. It never exports the hidden bit or either scalar before scoring.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 200,
    pythonKit: { href: 'ot-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'ot-gate-choice-distinguishing-experiment.json',
  });
}
