# OT Gate Challenge contract

Tier A: the win condition is a distinguishing attack, and a broken group or
checker condition could silently let an incorrect attack win.

## Objective and checker

`def adversary(oracle) -> int:` returns the integer `0` or `1`. A fresh
fair hidden bit is the receiver's choice. A trial succeeds exactly when the
returned bit equals that choice. Python's `True` and `False` count as `1` and
`0`: the shared Python runner converts them before the game sees the answer,
on the page and in the kit. Strings, floats, other integers and every other
shape end the batch as an error.

The honest exercise is the control. For a valid prime-subgroup sender
point `A` and uniform receiver scalar `r`, the public point is `rG` for choice
zero and `A+rG` for choice one. Translation by `A` permutes the subgroup, so
both views have the same distribution. Every adversary therefore has success
probability one half and signed advantage zero in this declared model. The
worked program for both exercises is the same subgroup test; here every `B`
is in the subgroup, so it always answers `0` and wins half of the games.

The malicious-sender exercise is a positive control. It substitutes a known
nonzero torsion point for `A`. Multiplication of `B` by the subgroup order is
the identity exactly when the choice is zero, so the reference attack succeeds
with probability 1 and signed advantage 1. The panel reports measured success,
its Wilson 95% interval, and `2p - 1` with the transformed interval.

## Oracle

`oracle.message(None)` may be called once. It returns a record containing only
`mode`, `A`, and `B`; both points are canonical 32-byte Edwards25519 encodings.
Each game may take at most 4 seconds.
It does not return the receiver or sender scalar, hidden bit, keys, messages,
ciphertexts, or random state. Any non-`None` argument or repeated query
permanently fails the game. Student exception, wrong return type, runtime-load
failure and timeout are separate named errors.

## Sampling and state

Each independent trial samples a new fair choice bit and a fresh uniform
receiver scalar in the Ed25519 prime-order field. Honest mode also samples a
fresh nonzero sender scalar. Malicious mode uses the declared fixed torsion
sender point so the experiment isolates the missing-validation condition. No
state is allowed across trials. A deliberate new Run receives a new immutable
run id and fresh games even when code and trial count are unchanged.

The Python runtime executes in a dedicated Worker. Its deadline is enforced
outside that Worker; timeout terminates it, and a later Run creates a clean
runner. Late results from retired or superseded runs cannot update the panel.

The take-home kit (`python/`) plays the same game. `run_game.py` keeps the game
in its own process and runs the student program in a separate Python process
that receives an oracle with the single method `message`, so the program cannot
read the hidden bit. It applies the page's value conversion, the 4-second limit
per game, and the rule that the first broken rule ends the batch even when the
program catches the error. The refusal and result texts of both games are kept
once in `python/fixtures/messages.json`, which both test suites read.

## Sources and scope

- EP2015-0267, doi:10.1007/978-3-319-22174-8_3, protocol and honest group model.
- CL14647, doi:10.1007/978-3-540-45146-4_9, semi-honest OT extension.
- EP2017-0370, doi:10.1016/j.ipl.2020.105975, original proof gap and repaired setting.
- CL18696, doi:10.17487/rfc7748, separate X25519 interface and validation rules.
- CL11469, doi:10.6028/NIST.SP.800-38D, authenticated decryption and IV uniqueness.

The five-source cap is exhausted. The Challenge does not claim that its
malicious-sender fixture is an X25519 all-zero attack, that one passing honest
batch proves the full protocol, or that the toy adaptation establishes UC
security. It does not test timing, cache behavior, transcript-salted KDF
deployment, ciphertext length leakage, IV collisions, or production code.
