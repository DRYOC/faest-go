package faest

import (
	"crypto/aes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/dryoc/faest-go/internal/test"
)

// drbg is the deterministic random generator of the NIST known-answer
// tests: AES-256 in counter mode, as in rng.c of the NIST framework. Each
// call of Read is one call of randombytes.
type drbg struct {
	key [32]byte
	v   [16]byte
}

func newDRBG(seed []byte) *drbg {
	d := new(drbg)
	d.update(seed)
	return d
}

// block increments the counter and writes its encryption to out.
func (d *drbg) block(out []byte) {
	for j := len(d.v) - 1; j >= 0; j-- {
		d.v[j]++
		if d.v[j] != 0 {
			break
		}
	}
	// The key is 32 bytes, so this cannot fail.
	c, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	c.Encrypt(out, d.v[:])
}

// update replaces the key and the counter, mixing in data, which is nil or
// 48 bytes.
func (d *drbg) update(data []byte) {
	var tmp [48]byte
	for i := 0; i < len(tmp); i += aes.BlockSize {
		d.block(tmp[i:])
	}
	for i := range data {
		tmp[i] ^= data[i]
	}
	copy(d.key[:], tmp[:32])
	copy(d.v[:], tmp[32:])
}

func (d *drbg) Read(p []byte) (int, error) {
	var b [aes.BlockSize]byte
	for i := 0; i < len(p); i += aes.BlockSize {
		d.block(b[:])
		copy(p[i:], b[:])
	}
	d.update(nil)
	return len(p), nil
}

// katDigests holds, for each parameter set, the SHA-256 digests of the NIST
// known-answer response file reduced to its first entry and of the complete
// file of 100 entries. The files are tests/data/reduced_PQCsignKAT_*.rsp and
// tests/data/PQCsignKAT_*.rsp of https://github.com/ait-crypto/faest-rs at
// commit 0cc2680, which implements version 3 of the specification.
var katDigests = map[ID][2]string{
	FAEST_128s:    {"1730db81bd07d1811ec88ff28d3bc9f2d583ba7cd99462e68a4a58ff183f0691", "04423aa7096a9f0fbcbbce0358508716ba8f6a53983e9623ad363abd4fbe44a7"},
	FAEST_128f:    {"8803349b69a4d62ec594c9ad2387742f17c390f60cb7f291e07dcb88b525ce7d", "e1e5750bf66583eb81c0ca10d5c9535dca91277375da85ae46e7d11380da135e"},
	FAEST_192s:    {"d1874fe5d82f1e603872b1e342c92075ad9d20ae9984e76efd28cb36af24393e", "6e6fdd843e97b10a4ddb0640483dff5b8444ecc6d2fa1950535da1733a5a6a38"},
	FAEST_192f:    {"7da405a79d46c919a4f1a10330bd8d03399de2a52302c12109a957cbce9d27d8", "cdda118527c8623e616912cb29b0cc2f7d40fd7c6efb0aeb0c4c1f8ba89265ca"},
	FAEST_256s:    {"19bc1d1ea85627b7c3609968e76682ac0619263283926586097bed73fc7022a3", "d5787d6c0988afb34c6aa0af480cb4b16f6ddbb342caa1faf21336970626d11f"},
	FAEST_256f:    {"c9d52db253b83c4132701d5b2344e9234a4487acedf5d2546d703f95cdf81c5a", "f95973d47dea2bc4c2d2b7ac782828ec1529cbd8d89e5ff8093e5c44c039c549"},
	FAEST_EM_128s: {"8079b60e7a0ab3222d6efd2970d6e506e393804fc329ecd24413279294ea8cd8", "de3dee1afaa84cca719801fad1b259540fd3cb97525c5bdc4826f989fb34f1c8"},
	FAEST_EM_128f: {"f768c3b0d9fd7f52d90611e27aae5941f715702960ba761f6336f2d8cabe8203", "7bd5faedf89ac598991906eaa8445009e4c5d97cc8b1ac489e2478bac77d7df0"},
	FAEST_EM_192s: {"f4516d978879f71e718af6f0bb98b143d91c83960c21afba7aadb7bc911383a4", "a17ac1e575558b1d0b97efff9d9f323e0071c221f8bea6afdd5369574bd26e68"},
	FAEST_EM_192f: {"9b53637e3c43e50de9c49d84d081d65286fd63612d002fde88e2be0cc51a8b96", "68d3a479085111b40d896ddec136dd0b731b0a6eeb95487ef38ec31955ae75de"},
	FAEST_EM_256s: {"2967633de3ba824608cf241d5a2f238030a806d961f6651e71c3f3bd6e546111", "53e9436da42d7602060df34593e3c48b6532e99c280804c042d51d7d24c776f5"},
	FAEST_EM_256f: {"4c07b3639abd0f1e631d0c175933fc51b5d34ebd321c61f85342e0cf92ca4a89", "dd72f934fde66a84c17930391541a726c162026135626d5ccfd75f1606f7b29f"},
}

// TestNISTKAT generates the NIST known-answer response file of each
// parameter set, as PQCgenKAT_sign does, and compares its digest: the first
// entry by default and all 100 entries with -long.
func TestNISTKAT(t *testing.T) {
	for id := FAEST_128s; id < _MaxParams; id++ {
		t.Run(id.String(), func(t *testing.T) {
			t.Parallel()
			count, want := 1, katDigests[id][0]
			if *runLong {
				count, want = 100, katDigests[id][1]
			}

			var entropy [48]byte
			for i := range entropy {
				entropy[i] = byte(i)
			}
			master := newDRBG(entropy[:])
			h := sha256.New()
			name := strings.ToLower(strings.ReplaceAll(id.String(), "-", "_"))
			fmt.Fprintf(h, "# %s\n\n", name)

			for i := 0; i < count; i++ {
				seed, msg := make([]byte, 48), make([]byte, 33*(i+1))
				_, _ = master.Read(seed)
				_, _ = master.Read(msg)

				rng := newDRBG(seed)
				pub, priv, err := GenerateKey(rng, id)
				test.CheckNoErr(t, err, "generating key")
				sig, err := SignRandomized(&priv, rng, msg)
				test.CheckNoErr(t, err, "signing")
				if !Verify(&pub, msg, sig) {
					t.Fatalf("signature %d rejected", i)
				}
				pk, _ := pub.MarshalBinary()
				sk, _ := priv.MarshalBinary()
				fmt.Fprintf(h, "count = %d\nseed = %X\nmlen = %d\nmsg = %X\npk = %X\nsk = %X\nsmlen = %d\nsm = %X%X\n",
					i, seed, len(msg), msg, pk, sk, len(msg)+len(sig), msg, sig)
				// The complete file has an empty line after each entry, and
				// the reduced one does not.
				if count > 1 {
					fmt.Fprintln(h)
				}
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				test.ReportError(t, got, want, count)
			}
		})
	}
}
