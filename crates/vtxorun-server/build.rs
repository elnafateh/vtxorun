fn main() {
    println!("cargo:rerun-if-changed=proto/vtxorun.proto");
    if std::env::var_os("CARGO_FEATURE_GRPC_UDS").is_some() {
        tonic_prost_build::configure()
            .build_client(true)
            .build_server(true)
            .compile_protos(&["proto/vtxorun.proto"], &["proto"])
            .expect("failed to compile vtxorun gRPC protos");
    }
}
