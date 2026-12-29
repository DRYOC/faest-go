# faest-go

> ⚠️ **EXPERIMENTAL** — FAEST is a candidate in the NIST call for additional post-quantum signatures, not a standard, and its specification may still change. This implementation has had no security audit and no independent review. Do not use it in production systems.

A pure Go implementation of the [FAEST](https://faest.info/) digital signature scheme, version 3.0 of the specification.

- All twelve parameter sets: FAEST and FAEST-EM at security levels 128, 192 and 256, each in a small (`s`) and a fast (`f`) variant.
- No dependencies outside the Go standard library, no cgo, no assembly.
- Produces the same signatures as the [reference implementation](https://github.com/faest-sign/faest-ref) when given the same randomness.

## Status

| Aspect | Status |
|--------|--------|
| Specification | FAEST v3.0 (September 2026) |
| Parameter sets | All twelve |
| Test vectors | Reference implementation (tag `nist-submission-v3.1.1`) and the NIST known-answer files |
| Security audit | **None** |
| Side channels | Written to run in constant time, not measured |
| API stability | None before 1.0 |

## Why FAEST

A FAEST key pair is an AES key `k` and a pair `(x, y)` such that encrypting `x` under `k` gives `y`. A signature is a zero-knowledge proof of knowledge of `k`, bound to the message.

Its security rests on symmetric primitives only: AES as a one-way function and SHAKE as a random oracle. It needs no lattice assumption, no noisy linear-algebra problem such as learning with errors or syndrome decoding, and no ring or cyclic structure. Progress in lattice cryptanalysis would not affect it.

The price is size and speed. Keys are small, but signatures take between 3.5 and 21 kilobytes, and signing and verifying take milliseconds.

## Usage

Go 1.24 or later.

```sh
go get github.com/dryoc/faest-go
```

```go
package main

import (
	"crypto/rand"
	"fmt"

	faest "github.com/dryoc/faest-go"
)

func main() {
	pub, priv, err := faest.GenerateKey(rand.Reader, faest.FAEST_128f)
	if err != nil {
		panic(err)
	}
	msg := []byte("FAEST only relies on AES and SHAKE")
	sig, err := faest.SignRandomized(&priv, rand.Reader, msg)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(sig), faest.Verify(&pub, msg, sig)) // 5170 true
}
```

Keys are encoded with `MarshalBinary` and decoded with `UnmarshalBinary`, in the byte format of the specification. `PrivateKey` implements `crypto.Signer`. `SignDeterministic` gives a signature that depends only on the key and the message.

## Parameter sets

Sizes are in bytes. Times are for one signature on an arm64 laptop, single-threaded, and are rough.

| Name | Public key | Private key | Signature | Sign (ms) | Verify (ms) |
|------|-----------:|------------:|----------:|----------:|------------:|
| FAEST-128s | 32 | 32 | 4066 | 12 | 12 |
| FAEST-128f | 32 | 32 | 5170 | 2.6 | 2.0 |
| FAEST-192s | 48 | 40 | 9410 | 28 | 25 |
| FAEST-192f | 48 | 40 | 11738 | 7.4 | 5.6 |
| FAEST-256s | 48 | 48 | 16626 | 53 | 51 |
| FAEST-256f | 48 | 48 | 20856 | 13 | 9.3 |
| FAEST-EM-128s | 32 | 32 | 3466 | 9.5 | 9.5 |
| FAEST-EM-128f | 32 | 32 | 4170 | 2.2 | 1.7 |
| FAEST-EM-192s | 48 | 48 | 7874 | 21 | 21 |
| FAEST-EM-192f | 48 | 48 | 9818 | 5.0 | 3.7 |
| FAEST-EM-256s | 64 | 64 | 14554 | 37 | 35 |
| FAEST-EM-256f | 64 | 64 | 18084 | 10 | 8.0 |

## How it is checked

The tests use the test vectors of the reference implementation, converted to JSON under [`testdata`](./testdata/).

- **Building blocks:** field arithmetic, the pseudo-random generator, the one-way functions, the vector commitment, the VOLE conversion, the universal hashes and the witness extension each match the reference vectors.
- **Signatures:** for each of the twelve parameter sets, the signature of the reference's test message under its test key has the digest the reference records for it.
- **NIST known answers:** the test regenerates the known-answer response file (`.rsp`) of each parameter set with NIST's deterministic random generator, and compares its SHA-256 digest with the file shipped in [faest-rs](https://github.com/ait-crypto/faest-rs/tree/main/tests/data). This covers key generation and signing: the first entry by default, and all 100 entries of each set with `-long`.
- **CRT tables:** the tables of the CRT-based multiplication are derived at first use and checked against the identity of Appendix B.6 of the specification.

```sh
go test ./...          # a few seconds
go test -long ./...    # adds the exhaustive table checks and all 1,200 NIST vectors
```

## Implementation notes

- **Constant time.** Operations on secret data avoid secret-dependent branches, memory accesses and loop bounds. The binary fields use carry-less multiplication without tables, and the AES and Rijndael circuits of the one-way function compute the S-box by inversion. The pseudo-random generator is `crypto/aes`, which runs in constant time where it has hardware support (amd64, arm64 and others).
- **Hedged signing.** The randomness of a signature is derived from the private key, the message and fresh random bytes, so a weak random number generator at signing time does not expose the key.
- **No precomputed tables in the source.** The CRT tables are derived when a parameter set is first used, which takes a few milliseconds.

## Related work

- The same code is proposed to Cloudflare's CIRCL library as `sign/faest`: [cloudflare/circl#756](https://github.com/cloudflare/circl/pull/756).
- [faest-ref](https://github.com/faest-sign/faest-ref) is the reference implementation, and [faest-rs](https://github.com/ait-crypto/faest-rs) is a Rust implementation by members of the FAEST team.

## References

- FAEST v3: Algorithm Specifications, version 3.0, September 2026. <https://faest.info/faest-spec-v3.0.pdf>
- Baum, Braun, Delpech de Saint Guilhem, Klooß, Orsini, Roy and Scholl, "Publicly Verifiable Zero-Knowledge and Post-Quantum Signatures From VOLE-in-the-Head", CRYPTO 2023. <https://ia.cr/2023/996>
- Yang, Sarkar, Weng and Wang, "QuickSilver: Efficient and Affordable Zero-Knowledge Proofs for Circuits and Polynomials over Any Field", CCS 2021. <https://ia.cr/2021/076>

## License

[MIT](./LICENSE).

The derivation of the CRT tables in `crt.go` is a port of the table generator of the FAEST reference implementation, and the test vectors under `testdata` come from its tests. The reference implementation is under the MIT license, copyright Sebastian Ramacher, AIT Austrian Institute of Technology; the notice is kept in `crt.go` and in `testdata/README.md`.
