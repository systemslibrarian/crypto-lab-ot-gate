# Literature accuracy pass

Checked 12 December 2026 against the five sources listed in
`challenge-contract.md` and the corresponding Crypto Papers library copies.
All DOI metadata was verified against Crossref on the same date.

## Fixed findings

- `src/main.ts` Privacy Audit and C3, plus the README introduction, described
  the reference sender-security proof as CDH in the random-oracle model without
  the later qualification. EP2017-0370 explains that the claimed CDH-only UC
  proof has a gap and gives a repair in a stronger gap-style setting. The page
  and README now state both the original claim and the corrected proof boundary.
- [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1)
  describes an optional all-zero check on the X25519 shared output. The ordinary
  browser transfer uses locally generated Edwards25519 subgroup points. Its
  decoder checks point encoding and curve membership. The lesson states that
  the ordinary path has no separate subgroup membership or identity check.
- The page and README now state NIST SP 800-38D's authenticated-decryption and
  per-key IV-uniqueness conditions, while distinguishing the lab's 96-bit
  random sampling from a proof that no collision occurs.

## No-change findings

- The exact one-half choice-hiding claim for valid prime-subgroup `A` and fresh
  uniform `r` follows from translation in the group and agrees with
  EP2015-0267. It is scoped to the public protocol point and does not imply full
  implementation security.
- The README already labels IKNP-style extension semi-honest and says malicious
  security needs an added consistency mechanism, matching CL14647.
- The existing simplified-KDF warning already distinguishes this teaching hash
  from the transcript-salted construction in EP2015-0267.
- The Challenge's malicious mode is expressly an invalid sender-point fixture,
  not a break of validated Simplest OT. Its exact torsion test and the honest
  negative control match the declared game rather than transferring a theorem
  to a different interface.

No vector, KAT, tested verdict, headline measurement, or existing cryptographic
implementation was changed. No blocker remains, and no new exhibit is proposed.
