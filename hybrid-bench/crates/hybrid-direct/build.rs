//! Compiles the Lightwallet `CompactTxStreamer` protobuf definitions for `hybrid-direct`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/compact_formats.proto");
    println!("cargo:rerun-if-changed=proto/service.proto");
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(
            &["proto/compact_formats.proto", "proto/service.proto"],
            &["proto"],
        )?;
    Ok(())
}
