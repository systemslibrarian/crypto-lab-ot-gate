# OT Gate Challenge kit

This dependency-free Python 3.11+ kit mirrors the browser's honest-subgroup and
deliberately malicious-sender choice-distinguishing experiments.

```bash
python run_game.py solutions/honest_baseline.py --mode honest --trials 1000
python run_game.py solutions/torsion_test.py --mode malicious-sender --trials 100
python -m unittest discover -s tests
```

Write `def adversary(oracle) -> int:`. Call `oracle.message(None)` exactly once.
It returns a mode and canonical 32-byte Edwards25519 encodings `A` and `B`.
Return the exact integer `0` or `1` for the receiver's hidden choice. No scalar,
key, message, ciphertext, hidden bit, or random state crosses the oracle boundary.

For an honest prime-subgroup `A` and uniform receiver scalar, `rG` and `A+rG`
have the same distribution; the included constant-bit program is therefore a
negative control with success probability one half. In malicious-sender mode,
`A` is deliberately a pure torsion point. Multiplying `B` by the subgroup order
detects whether its torsion component is present, so the included attack succeeds
exactly. This teaching attack demonstrates why group validation is a protocol
boundary; it is not an attack on a correctly validated deployment.

The helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, and `complement`
are in scope (`bytes` is Python's built-in type).
