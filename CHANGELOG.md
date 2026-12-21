# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[0.1.0]: https://github.com/dryoc/faest-go/releases/tag/v0.1.0
