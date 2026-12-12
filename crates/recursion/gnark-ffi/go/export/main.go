// export reads a gnark BLS12-381 Groth16 verifying key (and a proof) and prints their points as decimal lines, so a
// reader in another language needs no gnark encodings.
//
//	usage: export vk.bin [proof-raw-hex-file]
//
// Lines: alpha x y | beta, gamma, delta x0 x1 y0 y1 (G2, coordinate = c0 + c1 u) | ic x y (one per public input, the
// constant first) | a x y | b x0 x1 y0 y1 | c x y.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func line(name string, xs ...string) { fmt.Println(name + " " + strings.Join(xs, " ")) }
func l1(name string, p bls.G1Affine) { line(name, p.X.String(), p.Y.String()) }
func l2(name string, p bls.G2Affine) {
	line(name, p.X.A0.String(), p.X.A1.String(), p.Y.A0.String(), p.Y.A1.String())
}

func main() {
	f, err := os.Open(os.Args[1])
	must(err)
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	_, err = vk.ReadFrom(f)
	must(err)
	v := vk.(*g16.VerifyingKey)
	if len(v.PublicAndCommitmentCommitted) != 0 || len(v.CommitmentKeys) != 0 {
		must(fmt.Errorf("the key has commitments: not a plain Groth16 verifier"))
	}
	fmt.Println("# gnark BLS12-381 Groth16: decimal coordinates")
	l1("alpha", v.G1.Alpha)
	l2("beta", v.G2.Beta)
	l2("gamma", v.G2.Gamma)
	l2("delta", v.G2.Delta)
	for _, k := range v.G1.K {
		l1("ic", k)
	}
	if len(os.Args) > 2 {
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		must(err)
		pr := groth16.NewProof(ecc.BLS12_381)
		_, err = pr.ReadFrom(bytes.NewReader(b))
		must(err)
		p := pr.(*g16.Proof)
		if len(p.Commitments) != 0 {
			must(fmt.Errorf("the proof has commitments"))
		}
		l1("a", p.Ar)
		l2("b", p.Bs)
		l1("c", p.Krs)
	}
}
