// Generates the heals protocol code from proto/heals/v1/probe.proto at build
// time. Needs protoc on PATH (or PROTOC set).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        // The RPC is named Connect; tonic's generated `connect` constructor would clash.
        .build_transport(false)
        .compile_protos(&["proto/heals/v1/probe.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto/heals/v1/probe.proto");
    Ok(())
}
