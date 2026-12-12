//! Writes the BLS12-381 wrap circuit's constraints (constraints.json) and its template witness (groth16_witness.json) from the
//! pinned wrap vk and wrapped proof, and nothing else: no gnark build, no setup. The circuit's R1CS is then compiled from them by
//! crates/recursion/gnark-ffi/go/freeze (the file phase 2 of the ceremony starts from).
use std::path::PathBuf;

use clap::Parser;
use sp1_core_machine::utils::setup_logger;
use sp1_hypercube::{MachineVerifyingKey, SP1PcsProofOuter, ShardProof};
use sp1_primitives::SP1OuterGlobalContext;
use sp1_prover::{build::build_constraints_and_witness, verify::WRAP_VK_BYTES};
use sp1_recursion_gnark_ffi::GnarkWitness;

const WRAPPED_PROOF_BYTES: &[u8] = include_bytes!("../wrapped_proof.bin");

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    build_dir: PathBuf,
}

pub fn main() {
    setup_logger();
    let args = Args::parse();
    let wrap_vk: MachineVerifyingKey<SP1OuterGlobalContext> =
        bincode::deserialize(WRAP_VK_BYTES).expect("failed to deserialize wrap vk");
    let wrapped_proof: ShardProof<SP1OuterGlobalContext, SP1PcsProofOuter> =
        bincode::deserialize(WRAPPED_PROOF_BYTES).expect("failed to deserialize wrapped proof");
    std::fs::create_dir_all(&args.build_dir).expect("build dir");
    let (constraints, witness) =
        build_constraints_and_witness(&wrap_vk, &wrapped_proof).expect("constraints and witness");
    std::fs::write(args.build_dir.join("constraints.json"), serde_json::to_string(&constraints).unwrap())
        .expect("write constraints.json");
    std::fs::write(
        args.build_dir.join("groth16_witness.json"),
        serde_json::to_string(&GnarkWitness::new(witness)).unwrap(),
    )
    .expect("write groth16_witness.json");
    tracing::info!("wrote {} constraints to {:?}", constraints.len(), args.build_dir);
}
