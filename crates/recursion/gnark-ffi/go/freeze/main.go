// freeze: SP1's BLS12-381 wrap circuit for the phase-2 ceremony, without any setup.
//
//	go run ./freeze compile <dir>            constraints.json + groth16_witness.json -> groth16_circuit.bin (gnark's R1CS WriteTo),
//	                                         its SHA-256 and counts; the template witness must satisfy it; the file must read back
//	                                         to the same bytes
//	go run ./freeze prove <dir> <pk> <vk>    the prover's path with a ceremony's keys: R1CS from groth16_circuit.bin, the proving key
//	                                         by ReadDump (as ProveGroth16 reads it), prove the template witness, verify with the vk
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/succinctlabs/sp1-recursion-gnark/sp1"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "freeze:", err)
		os.Exit(1)
	}
}

func witnessInput(dir string) sp1.WitnessInput {
	os.Setenv("CONSTRAINTS_JSON", dir+"/constraints.json")
	os.Setenv("GROTH16", "1")
	data, err := os.ReadFile(dir + "/groth16_witness.json")
	must(err)
	var wi sp1.WitnessInput
	must(json.Unmarshal(data, &wi))
	return wi
}

func fileSHA(path string) string {
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	must(err)
	return hex.EncodeToString(h.Sum(nil))
}

func main() {
	if len(os.Args) < 3 {
		must(fmt.Errorf("usage: freeze compile <dir> | freeze prove <dir> <pk> <vk>"))
	}
	dir := os.Args[2]
	wi := witnessInput(dir)
	switch os.Args[1] {
	case "compile":
		circuit := sp1.NewCircuit(wi)
		t := time.Now()
		ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &circuit)
		must(err)
		fmt.Printf("compiled in %s: %d constraints, %d public, %d secret, %d internal variables\n", time.Since(t).Round(time.Second),
			ccs.GetNbConstraints(), ccs.GetNbPublicVariables(), ccs.GetNbSecretVariables(), ccs.GetNbInternalVariables())
		out := dir + "/groth16_circuit.bin"
		f, err := os.Create(out)
		must(err)
		w := bufio.NewWriterSize(f, 1<<22)
		_, err = ccs.WriteTo(w)
		must(err)
		must(w.Flush())
		must(f.Close())
		sum := fileSHA(out)
		fmt.Printf("groth16_circuit.bin sha256 %s\n", sum)
		// read back as the prover does, write again: the same bytes
		back := groth16.NewCS(ecc.BLS12_381)
		rf, err := os.Open(out)
		must(err)
		_, err = back.ReadFrom(bufio.NewReaderSize(rf, 1<<22))
		must(err)
		rf.Close()
		h := sha256.New()
		_, err = back.WriteTo(h)
		must(err)
		if again := hex.EncodeToString(h.Sum(nil)); again != sum {
			must(fmt.Errorf("read back and written again: sha256 %s, not %s", again, sum))
		}
		fmt.Println("read back: same bytes")
		assignment := sp1.NewCircuit(wi)
		wit, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
		must(err)
		t = time.Now()
		must(back.IsSolved(wit))
		fmt.Printf("the template witness satisfies it (%s)\n", time.Since(t).Round(time.Second))
	case "prove":
		if len(os.Args) != 5 {
			must(fmt.Errorf("usage: freeze prove <dir> <pk> <vk>"))
		}
		ccs := groth16.NewCS(ecc.BLS12_381)
		rf, err := os.Open(dir + "/groth16_circuit.bin")
		must(err)
		_, err = ccs.ReadFrom(bufio.NewReaderSize(rf, 1<<22))
		must(err)
		rf.Close()
		pk := groth16.NewProvingKey(ecc.BLS12_381)
		pf, err := os.Open(os.Args[3])
		must(err)
		t := time.Now()
		must(pk.ReadDump(bufio.NewReaderSize(pf, 1<<22)))
		pf.Close()
		fmt.Printf("proving key read (ReadDump) in %s\n", time.Since(t).Round(time.Second))
		vk := groth16.NewVerifyingKey(ecc.BLS12_381)
		vb, err := os.ReadFile(os.Args[4])
		must(err)
		_, err = vk.ReadFrom(bytes.NewReader(vb))
		must(err)
		assignment := sp1.NewCircuit(wi)
		wit, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
		must(err)
		t = time.Now()
		proof, err := groth16.Prove(ccs, pk, wit)
		must(err)
		fmt.Printf("proved in %s\n", time.Since(t).Round(time.Second))
		pub, err := wit.Public()
		must(err)
		must(groth16.Verify(proof, vk, pub))
		fmt.Println("the proof verifies with the ceremony's vk")
		// and a changed public input must not
		bad := sp1.NewCircuit(wi)
		bad.ExitCode = 7
		bw, err := frontend.NewWitness(&bad, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
		must(err)
		if groth16.Verify(proof, vk, bw) == nil {
			must(fmt.Errorf("a changed public input verified"))
		}
		fmt.Println("a changed public input is refused")
	default:
		must(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
