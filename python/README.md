# OT Gate Challenge: the Python kit

The same game as the Challenge on the OT Gate page, on your own computer.
You need Python 3.11 or newer and nothing else.

Run only your own or trusted Python files. The kit starts each program with
your local account’s permissions, including access to files and the network
that your account can use.

## Start here

```bash
python run_game.py starters/adversary.py
python run_game.py starters/adversary.py --mode malicious-sender
```

Open `starters/adversary.py` in your editor, write your test where it says
`# TODO`, and run it again. Each run plays 100 fresh games (choose another
number with `--trials 200`) and prints how often your guess was right.

## The game

In oblivious transfer the receiver chooses message 0 or 1 and sends one point B.
The sender must not learn the choice. You play the sender and guess it.

- The sender sends a point A. The receiver picks a secret number r and sends
  B = rG if it chose 0, or B = A + rG if it chose 1. G is the base point of
  Edwards25519.
- Write `def adversary(oracle) -> int:`. Call `view = oracle.message(None)`
  once. `view["A"]` and `view["B"]` are the 32-byte encodings (bytes) of A and B,
  and `view["mode"]` is the name of the exercise. You never see the choice bit
  or the secret numbers.
- A point is 32 bytes, little-endian: y in the low 255 bits, and the lowest bit
  of x in the top bit of the last byte. The curve is
  -x^2 + y^2 = 1 + D*x^2*y^2 with numbers mod P = 2^255 - 19 and
  D = -121665/121666 mod P.
- Return your guess, 0 or 1. You win the game when it equals the receiver's
  choice. `True` and `False` count as 1 and 0, as on the page.

The two exercises (`--mode`), with their names on the page:

| `--mode` | On the page | What A is |
| --- | --- | --- |
| `honest` (the default) | Honest sender: A in the prime-order subgroup | A = aG with a fresh secret number a in every game |
| `malicious-sender` | Malicious sender: small-order point A | the same point T of order 8 in every game; the receiver does not check A |

Every game draws a new fair choice bit and a new secret receiver number r.

## Rules

The native kit runs your code in a child Python process. The runner keeps the
game state in its own process and exchanges exercise messages through the
`message` oracle. The child process keeps your local account’s permissions.

- One `message(None)` call per game. A second call or any other argument ends
  the game.
- At most 4 seconds per game.
- Your answer must be 0 or 1.
- The first broken rule ends the game and the whole batch as an error, even
  when your program catches the error. An error is never counted as a loss.

## Results

`run_game.py` prints the numbers that the page shows: wins, success rate,
signed advantage (2 × success rate − 1, where 0 means no better than a coin
flip and 1 means always right) with its Wilson 95% interval, and your guesses
in each world. With 20 trials or fewer it also prints every game.

## What is in the kit

- `starters/adversary.py`: the page's starter program.
- `solutions/torsion_test.py`: the page's worked solution. Try it with both
  modes: it is right in every game against the malicious sender, and right in
  only half of the games against the honest sender.
- `run_game.py`: plays the games and counts the wins.
- `oracle.py` and `labkit/game.py`: the game, the same as on the page.
- `labkit/helpers.py`: the helpers `hex`, `xor`, `blocks`, `concat`, `equal`,
  `complement` and `fill`, the same file as on the page. They are already in
  scope in your program.
- `fixtures/`: values that the page's tests and the kit's tests both check.
- `tests/`: the kit's own tests. Run them with `python -m unittest discover -s tests`.

This is a classroom game on the lab's own toy setup. The attack works only
because the receiver here uses A without checking that it is in the
prime-order subgroup.
