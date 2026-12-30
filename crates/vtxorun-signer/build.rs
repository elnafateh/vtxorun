fn main() {
    println!("cargo:rerun-if-changed=proto/signer.proto");
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&["proto/signer.proto"], &["proto"])
        .expect("failed to compile vtxorun-signer gRPC protos");
}
