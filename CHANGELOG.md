# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-29

### Changed

- **Faster signing and verification, with the same output.** Signing takes 24 to 32% less time for the fast parameter sets and 11 to 15% less for the small ones; verification 13 to 30% and 9 to 16% less. A signature needs about 60% fewer allocations. Every signature is unchanged: the reference vectors and all 100 NIST known answers of each parameter set still match.
  - The proof computes the conjugates of a byte from a table of the constants α^(i·2^j) instead of squaring its bits seven times: half the field multiplications for the signer, and no intermediate lists.
  - Where the signer multiplies a constant by a bit of the witness, the product is selected by a mask instead of computed by a field multiplication.
  - The constraint that a witness value is a bit takes the signer one squaring instead of four multiplications.
  - The pseudo-random generator encrypts each counter block in place, and the leaf commitments share one buffer, so neither allocates per call any more.
- The sign and verify benchmarks use a fixed key and report allocations. The signer retries until its challenge meets the grinding condition, so its cost depends on the key, and a random key made two runs incomparable.

## [0.1.0] - 2026-12-21

First release: FAEST version 3.0 in pure Go.

### Added

- The FAEST signature scheme, version 3.0 of the specification, for all twelve parameter sets (FAEST and FAEST-EM at levels 128, 192 and 256, small and fast).
- Key generation, randomized (hedged) signing, deterministic signing and verification.
- Binary encoding of keys in the format of the specification, and `crypto.Signer` on private keys.
- Tests against the test vectors of the reference implementation (tag `nist-submission-v3.1.1`): every building block, and complete signatures for all parameter sets.
- Test against the NIST known-answer files: all 100 entries of each parameter set are regenerated and compared by digest with the files shipped in faest-rs.
- Derivation of the CRT multiplication tables at first use, checked against Appendix B.6 of the specification.

### Security

- Operations on secret data are written to run in constant time: table-free field arithmetic and an S-box computed by inversion.
- No security audit has been done.

[0.1.1]: https://github.com/dryoc/faest-go/releases/tag/v0.1.1
[0.1.0]: https://github.com/dryoc/faest-go/releases/tag/v0.1.0
