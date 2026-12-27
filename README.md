# crypto-lab-ot-gate

## What It Is

crypto-lab-ot-gate demonstrates a 1-of-2 Oblivious Transfer adaptation of the Simplest OT protocol (Chou-Orlandi 2015) over Edwards25519. A sender holds two messages M0 and M1. A receiver selects one message using a choice bit b ∈ {0,1} and receives M_b. For honest protocol execution, the sender cannot infer b from the uniformly distributed point. The receiver cannot access the unselected plaintext under the lab’s assumptions. Both unpadded ciphertexts reveal their messages’ UTF-8 byte lengths, and the channel display previews the ciphertexts with the IVs omitted. The sender displays the byte count of each sealed value, which includes the 16-byte GCM tag. Each IV is a separate 12 bytes. The protocol uses one round of Edwards25519 Diffie-Hellman exchange followed by AES-256-GCM encryption of both messages under keys derived from the shared secrets. For a sender point in the prime-order subgroup and a fresh uniform receiver scalar, the point the receiver sends has the same distribution for either choice. This argument covers that protocol message. Implementation-level privacy also depends on input validation and side channels. The ordinary transfer uses locally generated subgroup points. The point decoder checks encoding and curve membership, and the ordinary transfer has no separate subgroup membership or identity check. The original paper gave a CDH-based argument in the random-oracle model; Genç, Iovino and Rial later identified a gap in the claimed CDH-only UC proof and supplied a repair in a stronger gap-style setting. Chou and Orlandi describe Simplest OT over a prime-order group. This lab uses Edwards25519 points, and RFC 7748 defines the separate X25519 interface. OT is complete for two-party computation — any function computable securely by two parties can be built from OT as the sole primitive.

The final **Challenge** asks students to write `def adversary(oracle) -> int:` in Python. The program plays the sender: one call `oracle.message(None)` returns the 32-byte encodings of the points A and B (and the exercise name), and the program returns its guess, 0 or 1, of the receiver's fair choice bit. A game is won when the guess equals the choice. With the honest sender (A in the prime-order subgroup), B has the same distribution for both choices, so every program wins half of the games on average. With the malicious sender, A is a fixed point of order 8 and the receiver does not check it; testing whether L·B is the identity (L is the order of the prime-order subgroup) gives the choice in every game. The worked solution is that test; against the honest sender it always answers 0 and wins half of the games. Python runs in the browser with 4 seconds per game. The downloadable kit (Python 3.11 or newer, no packages) plays the same games, with the same rules and the same words, and runs the program in a child process. The runner keeps game state in its own process. Run only your own or trusted Python files, since the child runs with your local account’s permissions.

The lab now also runs IKNP-style OT extension as presented in [Boneh–Shoup v0.6 §23.7](https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_6.pdf) on top of its Chou–Orlandi base OTs: 128 reversed-role public-key OTs become N measured transfers using AES-128-CTR, SHA-256, and XOR. The extension receiver expands its two keys per base OT into 256 columns, and the extension sender expands its one selected key per base OT into 128 columns. Each transfer yields two sender pads and one chosen receiver pad. This construction is semi-honest only; the deliberately broken mode reproduces the book's corrupt-receiver attack.

Each batch reserves fresh, block-aligned AES stream positions and global
one-based hash indices under its base setup. Cancelled batches consume their
reserved positions too. The page prints the range and exposes the first full
hash input and output for inspection. Malicious mode fixes the probe choices at
1 and consumes the base setup; returning to honest mode requires 128 fresh base
OTs. The message-masking API accepts 1–32 bytes per message, bounded by its
SHA-256 pad (the page uses 16 bytes).

## All-or-nothing disclosure connection

[Section E](https://systemslibrarian.github.io/crypto-lab-ot-gate/#andos) links this two-message private-choice experiment to Brassard, Crépeau and Robert’s [All-or-Nothing Disclosure of Secrets](https://doi.org/10.1007/3-540-47721-7_17) (CRYPTO ’86; proceedings 1987). The historical goal is private selection of one of a sender’s secrets while protecting the others. It is distinct from an all-or-nothing transform and from mutual fair exchange.

Choose one of two fictional archive capsules. The existing `runFullOT` computes fresh Edwards25519 values and AES-GCM ciphertexts; the panel checks that the decrypted plaintext matches the selected capsule and tries the receiver’s key against the unselected ciphertext. The UI permits one selection per teaching session, with explicit reset. Reset creates a fresh transfer and can reveal another message; this is not an enforced payment or lifetime-access policy.

This extension does not implement the original ANDOS construction or general 1-out-of-n OT. It retains the existing simplified KDF and validation limits below. Authentication rejection under one supplied key is an execution check, not a proof against all adversaries. Both parties and all secrets remain observable to the local simulator.

See the [Applied Cryptography reading path](https://crypto-lab.systemslibrarian.dev/learn/applied-cryptography/) and [Fair Exchange Workshop](https://crypto-lab.systemslibrarian.dev/learn/fair-exchange/) for the related but different exchange goal.

## When to Use It

- OT is one building block for MPC protocols that evaluate arbitrary Boolean or arithmetic circuits. [IKNP §3, Figure 1](https://iacr.org/archive/crypto2003/27290145/27290145.pdf#page=8) describes the sender's paired inputs and the receiver's choice bits. With private channels and a suitable honest majority, general-purpose MPC can also be built from secret sharing ([Ben-Or, Goldwasser and Wigderson, 1988, p. 1](https://www.math.ias.edu/~avi/PUBLICATIONS/MYPAPERS/GBW88/GBW88.pdf)).
- Use an OT-extension-based private set intersection protocol when two parties need to find common elements without revealing their full sets — efficient PSI research includes this construction family.
- Do not use base OT (without extension) when millions of OTs are required — the elliptic curve cost is prohibitive. Use IKNP OT extension instead.
- Do not use this protocol in post-quantum threat models — discrete log on Edwards25519, and with it CDH, is broken by Shor's algorithm. Post-quantum OT from lattice assumptions exists but is not standardized.
- Do not use OT alone when the computation involves more than two parties — use full MPC frameworks like SPDZ or ABY.
- Do NOT use this code in production — it is a browser teaching demo; build on a vetted MPC/OT library for real systems.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-ot-gate](https://systemslibrarian.github.io/crypto-lab-ot-gate/)**

Enter two messages as the sender and select your choice as the receiver. The walkthrough computes real Edwards25519 values and AES-256-GCM ciphertexts with a simplified teaching KDF. The privacy audit explains the modeled view of each party. The run checks the chosen plaintext and whether opening the other ciphertext under the receiver key fails. Its privacy claims depend on the stated assumptions.

If the ordinary transfer check fails, the walkthrough withholds the completion verdict and offers Reset & Re-initialize. When the receiver’s selection button has focus, keyboard focus moves to that reset action. On success, the same status announces the recovered choice and the key agreement.

Four teaching visuals sit on top of the real protocol (they never fake a value):

1. **Key-reconciliation panel** — after the receiver decrypts, the demo shows the two *independent* routes to the shared secret side by side: the receiver's `r·A` and the sender's `a·B` (or `a·(B−A)` when b=1). Both are computed from real curve math and shown landing on the *same* point `arG` (highlighted green), while the sender's other key lands elsewhere (red) — making the commutativity the whole protocol rests on visible instead of algebraic.
2. **Color-coded value chips** — the sender's `k₀`/`k₁` and the receiver's derived key carry matching green/red chips. The colors are learner annotations based on both roles' values. The receiver displays its choice separately and sends only the point B to the sender.
3. **Choice-hiding match** — the visualizer is a 10-round game with a running accuracy tally against the dashed 1-in-3 baseline, plus a "let the computer guess 1000×" button that runs 1000 real challenges and plots the measured ~33% hit rate. The computer guesses without inspecting the points, which gives an expected hit rate of one in three. A short match can finish above or below that baseline by chance. Choice hiding follows from the subgroup argument: adding A permutes the prime-order subgroup, so shifting a uniform point by A preserves its distribution.
4. **OT extension, run** — perform 128 real Chou–Orlandi base OTs, expand 1,000, 10,000, or 100,000 transfers, inspect a 16×16 matrix window, and check the chosen output and the other candidate against their known fixture messages. The XOR-masked extension payloads carry no authentication tag. The hash inspector shows both 32-byte SHA-256 digests; the 16-byte lesson payload uses only the first 16 bytes of the corresponding digest. At the displayed 16-byte payload size, each transfer adds 16 bytes of receiver correction and two 16-byte masked sender payloads, before base OT and framing. The comparison separates local browser timing after base setup from extrapolated base-only time. Both roles run on one device. Turning on the visibly broken equation-23.23 mode recovers the sender's real 128-bit secret and opens both messages in every later transfer.
5. **Challenge** — write a Python program that guesses the receiver's choice bit from A and B. Against the honest sender no program does better than one half; against the malicious sender, whose A is a point of order 8, a test for membership in the prime-order subgroup is right in every game.

The extension's transfer indices belong to one base setup. Each subsequent batch using that setup starts at an AES block boundary, so the gap after indices 1–1,000 represents unused padding. Fresh base OTs reset the index to 1.

First-use micro-glosses (scalar, base point G, `a·P`, `H`, why B hides b) are inlined so a newcomer to elliptic-curve crypto has an on-ramp without cluttering the narrative for those who already know.

## What Can Go Wrong

- **Malicious sender substituting A:** a malicious sender can send a specially crafted A (e.g., a low-order point outside the prime-order subgroup) so that `B = rG + bA` carries a torsion component that depends only on `b` — revealing the receiver's choice. The Simplest OT is secure against a semi-honest sender but requires a subgroup/torsion check on A for malicious security. (Sending `A` = the identity is a different failure: it makes `k₀` and `k₁` collapse to the same value, handing the receiver *both* messages.)
- **Malicious receiver sending invalid B:** a malicious receiver can send B values outside the curve's prime-order subgroup, potentially extracting information about both messages. Subgroup membership checks on B are required for malicious security.
- **Simplified key derivation:** this demo derives keys as `H(a·B)` / `H(r·A)` — the shared point alone. The real protocol salts the hash with the transcript: Chou-Orlandi define `H : (G × G) × G → {0,1}^κ` and compute `k_j = H_(A,B)(a·B − j·aA)`, receiver side `k_R = H_(A,B)(r·A)`. That salt keeps the random oracle local to the session; without it a man-in-the-middle can relay A, forward `B' = A + B` to the sender, and shift the ciphertexts so the receiver decrypts the *wrong* message (paper, "Non-Malleability in Practice"). Treat the demo's KDF as a teaching simplification, not the scheme.
- **Reusing the receiver's scalar r:** the *sender's* key A = aG is meant to be reused — Chou-Orlandi run setup once and amortize A over all m transfers, which is exactly where the protocol's speed comes from (2 + 3m exponentiations for m OTs). What must be fresh per transfer is the receiver's scalar r: reusing it under the same A repeats the shared point and can link transfers. B also repeats when the two choice bits are the same. Reusing A safely also depends on the transcript-salted KDF above.
- **Side-channel on choice encoding:** the receiver's B computation differs based on b — implementations must ensure the two code paths take equal time and access the same memory to prevent timing and cache-based choice leakage.
- **Missing post-quantum security:** Quantum computers exist today. Fault tolerance controls errors. Q-Day here would require enough capacity and speed to compromise Edwards25519-based OT at real key sizes. Lattice-based OT (e.g., from LWE) is an active research area without mature standardization.
- **Semi-honest OT extension:** the extension assumes the receiver follows the protocol. The broken mode sends the malformed first 128 rows from Boneh–Shoup equation 23.23; with the explicitly labelled known-plaintext assumption, those probes recover the sender's secret `r`, after which both messages in every later transfer open. A malicious-secure extension needs an additional consistency check.
- **GCM IV uniqueness:** NIST SP 800-38D requires IV uniqueness under each key and authenticated decryption. The lab samples a fresh 96-bit IV for every encryption and rejects a failed tag, but random sampling is not a proof that an IV collision can never occur.

## Real-World Usage

- **[MASCOT](https://eprint.iacr.org/2016/505) / SPDZ-style MPC:** MASCOT uses OT-based preprocessing to generate authenticated multiplication material for a SPDZ-style online phase. OT is one preprocessing route, not a property of every protocol bearing the SPDZ name.
- **Private set intersection:** high-performance PSI research includes OT-extension constructions. [Google's published private intersection-sum work](https://research.google/pubs/private-intersection-sum-protocols-with-applications-to-attributing-aggregate-ad-conversions/) says its deployed ad-conversion protocol used Diffie–Hellman double masking and evaluated random-OT alternatives; [Meta's published PSI work](https://engineering.fb.com/2023/08/08/security/how-meta-is-improving-password-security-and-preserving-privacy/) includes private password lookup. Those deployments demonstrate PSI applications, not deployment of this lab's exact IKNP construction.
- **[IRTF Prio3 / VDAF](https://datatracker.ietf.org/doc/draft-irtf-cfrg-vdaf/) (`draft-irtf-cfrg-vdaf`, still an Internet-Draft, not an RFC):** uses a related secret-sharing and MPC approach for aggregate telemetry without revealing individual measurements.
- **[EMP-toolkit](https://github.com/emp-toolkit/emp-ot):** open-source MPC research software with concrete base-OT and IKNP-style OT-extension implementations.

## Testing

Automated tests check the outcomes of the classroom transfers and several
conditions of the security model. `npm test` runs a Vitest suite (`src/ot.test.ts`)
against the real protocol code in `src/ot.ts`:

- **Correctness:** for both choice bits, the receiver recovers exactly M_b, over
  a fixed check and 25 random sessions. Exact rejection sampling is exercised at
  the field-order boundary, and the normally rare receiver scalar `r = 0` is
  forced for both choices to verify full-subgroup coverage and matching keys.
- **Sender-message privacy check:** the receiver's key fails to decrypt M_{1-b} in the tested transfers (AES-256-GCM
  authentication rejects), and the receiver key equals the *chosen* sender key
  but never the other.
- **Key-derivation identity:** H(r·A) = H(a·B) when b=0 and H(a·(B−A)) when b=1,
  recomputed independently from public transcript values plus the sender scalar.
- **Receiver-choice privacy conditions:** B(b=0) and B(b=1) are both valid, distinct curve
  points and the sender's encryption never branches on b.
- **Choice-hiding visualizer:** samples three valid curve points independently, so values can repeat. The quiz scores which slot used the shifted rule. The slot is selected by the CSPRNG and independent guesses have a one-in-three expected hit rate.
- **Key reconciliation:** the receiver's `r·A` and the sender's `a·B` /
  `a·(B−A)` are asserted byte-identical (the point both parties reach), the
  reconciled key equals the receiver's actual protocol key, and the unchosen key
  differs — the same identity the teaching panel visualizes.

`src/ext/ext.test.ts` checks the executable extension itself: two random
N=1,000 runs and one N=100,000 run; the row-wise `q` identity; transpose
round-trip; the complete toy n=4 sender-view distribution; exact recovery of
the sender's `r` and both later messages in the corrupt-receiver fixture; and
the 128 transcript-salted base-OT key identities.

`src/ext/reuse.test.ts` covers consecutive, concurrent and cancelled batches,
caller-owned choice buffers mutated during awaited work, retired compromised
setups, message-size boundaries and truncated buffers. It
compares repeated-run AES expansion and global-index SHA-256 pads with independent
Node crypto calculations. The browser claims suite checks those fresh ranges,
independently recomputes the displayed full hash, verifies fixed probe choices,
and requires a fresh setup after malicious mode.

Two published primitive KATs are pinned: one four-block AES-128-CTR vector from
[NIST SP 800-38A §F.5.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)
(64 bytes, longer than one AES block), and one 1,304-bit SHA-256 long-message
vector from NIST's [CAVP byte-oriented SHA test set](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/Secure-Hashing)
(163 bytes, longer than one SHA-256 block). There are no standardized IKNP
known-answer vectors, so protocol correctness is tested through its algebraic
identities and end-to-end computed outputs rather than credited to NIST.

```bash
npm test          # Vitest crypto tests + mutation-report rejection fixtures
npm run test:workflow # executable least-privilege and fail-closed CI policy
npm run test:a11y # Playwright claims + Challenge/Further-reading + WCAG A/AA gates
npm run test:mutations # Clean committed tree required; ten replayable source mutations
npm run test:challenge-mutations # the Challenge game's 22 deliberate mistakes, each caught by its own test
```

The browser panel links `ot-gate-python-kit.zip`. The native kit runs Python with your local account’s permissions. Run only your own or trusted Python files. After extracting it, run:

```bash
python run_game.py starters/adversary.py
python run_game.py solutions/torsion_test.py --mode malicious-sender
python run_game.py solutions/torsion_test.py --mode honest --trials 200
python -m unittest discover -s tests
```

CI runs exact-lock installs, high-severity audits, unit tests, workflow controls
and production builds on Node 22, 24 and 26. The browser/accessibility suite and
mutation gate must also pass before the aggregate `build` context succeeds or a
non-PR run receives Pages deployment authority. Each mutation must compile,
change the JavaScript bundle, fail its exact owning assertion with retries
disabled, then restore the original bundle hash and a green owning test. Missing
tests, browser/startup failures, signals and runner errors are rejected. Node
regression fixtures exercise those rejections; any nonzero exit alone is
insufficient.

The clean local gate contains 69 Vitest tests (one of them runs the 22
Python-kit tests when `python3` is installed), 6 mutation-report rejection
tests, 8 workflow-policy tests and 59 production-browser tests. The
Challenge's 22 source mutations and the pre-existing extension's 10 source
mutations are also required to be killed and restored.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-ot-gate
cd crypto-lab-ot-gate
npm install
npm run dev
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Simplest OT protocol, Correctness and security, Challenge.** Tung Chou and Claudio Orlandi, “The Simplest Protocol for Oblivious Transfer,” Lecture Notes in Computer Science, 2015, pp. 40–58. [doi:10.1007/978-3-319-22174-8_3](https://doi.org/10.1007/978-3-319-22174-8_3). Simplest OT protocol: Read the protocol and the corrected transcript-salted random-oracle input used by the real construction. Correctness and security: The receiver-choice distribution and the protocol’s stated adversary model supply the baseline for the security exhibits. Challenge: The protocol of this Challenge. It is defined for a group of prime order, as in the honest exercise.
- **OT extension.** Yuval Ishai, Joe Kilian, Kobbi Nissim and Erez Petrank, “Extending Oblivious Transfers Efficiently,” Lecture Notes in Computer Science, 2003, pp. 145–161. [doi:10.1007/978-3-540-45146-4_9](https://doi.org/10.1007/978-3-540-45146-4_9). OT extension: The semi-honest OT-extension construction explains how a small base set expands to many transfers; malicious security needs an added consistency mechanism.
- **All-or-nothing disclosure.** Gilles Brassard, Claude Crépeau and Jean-Marc Robert, “All-or-Nothing Disclosure of Secrets,” Advances in Cryptology – CRYPTO ’86, Lecture Notes in Computer Science, vol. 263, 1987, pp. 234–238. [doi:10.1007/3-540-47721-7_17](https://doi.org/10.1007/3-540-47721-7_17). All-or-nothing disclosure: The source of Section E: a sender holds several secrets, and the receiver obtains the one it chooses without revealing which and without learning the others; the section runs the two-secret case with this lab's OT, not the paper's own construction.
- **Simplest OT protocol, Correctness and security, Challenge.** Ziya Alper Genç, Vincenzo Iovino and Alfredo Rial, ““The simplest protocol for oblivious transfer” revisited,” Information Processing Letters, vol. 161, 2020, p. 105975. [doi:10.1016/j.ipl.2020.105975](https://doi.org/10.1016/j.ipl.2020.105975). Simplest OT protocol: The paper identifies the gap in the original CDH-only UC proof and states the stronger proof setting needed for the claimed security. Correctness and security: Use the revised proof analysis when interpreting what the live correctness and decryption checks do not establish. Challenge: A later look at the security proof of the same protocol. A good result in the honest exercise is a measurement, not a proof that the whole protocol is secure.
- **Challenge.** Cas Cremers and Dennis Jackson, “Prime, Order Please! Revisiting Small Subgroup and Invalid Curve Attacks on Protocols using Diffie-Hellman,” IEEE 32nd Computer Security Foundations Symposium (CSF), 2019. [doi:10.1109/csf.2019.00013](https://doi.org/10.1109/csf.2019.00013). Challenge: Shows the gap between proofs that assume a prime-order Diffie-Hellman group and implementations that use, or can be pushed into, groups with small subgroups, with attacks on low-order points and mitigations such as excluding low-order elements; the Challenge's malicious sender uses this gap, sending an unchecked point of order 8 on Edwards25519 to learn the receiver's choice.
- **OT extension.** Marcel Keller, Emmanuela Orsini and Peter Scholl, “Actively Secure OT Extension with Optimal Overhead,” Advances in Cryptology – CRYPTO 2015, Lecture Notes in Computer Science, 2015, pp. 724–741. [doi:10.1007/978-3-662-47989-6_35](https://doi.org/10.1007/978-3-662-47989-6_35). OT extension: An OT extension secure against actively malicious parties; Section D names its consistency check (KOS15) as what the lab's semi-honest IKNP extension lacks, which is why the broken mode's corrupt receiver can recover the sender's secret.
- **Simplest OT protocol, Challenge.** A. Langley, M. Hamburg and S. Turner, “Elliptic Curves for Security,” RFC 7748, 2016. [doi:10.17487/rfc7748](https://doi.org/10.17487/rfc7748). Simplest OT protocol: Sections 5–6 define the separate X25519 interface and its all-zero and input-processing rules; this lab instead needs Edwards point addition. Challenge: Section 4.1 gives edwards25519, the order of its prime-order subgroup (the number L in the worked solution) and the cofactor 8. Section 6.1 describes a different check that belongs to X25519 only: reject an all-zero shared secret.
- **Correctness and security, Implementation caveats.** M J Dworkin, “Recommendation for block cipher modes of operation : GaloisCounter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Correctness and security: Sections 5 and 8 require authenticated decryption and unique IVs under each key, matching the lab’s nonce and rejection caveats. Implementation caveats: The authenticated-encryption requirements support the page’s explicit unique-IV and authentication-failure conditions.

<!-- END GENERATED FURTHER READING -->

The list lives in `src/reading.json` and is written here and into the page by
`npm run reading:write`; `docs/doi-verification.json` holds one bibliographic record per DOI.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Garbled Gate](https://systemslibrarian.github.io/crypto-lab-garbled-gate/)
- [Silent Tally](https://systemslibrarian.github.io/crypto-lab-silent-tally/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Oblivious Shelf](https://systemslibrarian.github.io/crypto-lab-oblivious-shelf/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- **Garbled Gate:** garbled circuits, which use oblivious transfer to deliver input labels.
- **Silent Tally:** Shamir-based MPC secure sum.
- **FROST Threshold:** threshold signatures.
- **Oblivious Shelf:** IT-PIR for library query privacy.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
