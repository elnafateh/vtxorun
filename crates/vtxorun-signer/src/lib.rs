pub mod client;
pub mod server;

pub mod proto {
    tonic::include_proto!("vtxorun.signer.v1");
}

pub use client::{MtlsClientConfig, RemotePolicySigner, SignerClientError, SignerEndpointConfig};
pub use server::{MtlsServerConfig, MtlsSignerServer, SignerService, UdsSignerServer};
