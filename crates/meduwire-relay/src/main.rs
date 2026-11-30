use std::sync::Arc;
use std::time::Duration;
use meduwire_crypto::{
    CompositeVerifier, IdentityVerifier, LocalMockVerifier, StarknetRpcVerifier,
    DEFAULT_STARKNET_RPC_URL,
};
use meduwire_relay::{RelayConfig, RelayServer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut config = RelayConfig::from_env();
    let mut rpc_url = std::env::var("MEDUWIRE_STARKNET_RPC")
        .unwrap_or_else(|_| DEFAULT_STARKNET_RPC_URL.to_string());
    let mut mock_auth = std::env::var("MEDUWIRE_MOCK_AUTH")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rpc-url" => {
                if let Some(val) = args.next() {
                    rpc_url = val;
                }
            }
            "--mock-auth" => {
                mock_auth = true;
            }
            "--bind" => {
                if let Some(val) = args.next() {
                    config.bind_addr = val;
                }
            }
            other if !other.starts_with('-') => {
                config.bind_addr = other.to_string();
            }
            _ => {}
        }
    }

    let starknet_verifier: Arc<dyn IdentityVerifier> = if mock_auth {
        Arc::new(LocalMockVerifier::new([0x42; 32]))
    } else {
        Arc::new(StarknetRpcVerifier::new(&rpc_url, Duration::from_secs(3600)))
    };
    let verifier: Arc<dyn IdentityVerifier> = Arc::new(CompositeVerifier::new(starknet_verifier));

    println!(
        "MeduWire Relay (by Heretic City) starting | auth={} | max_queue_per_peer={} | max_total_queue_bytes={}",
        if mock_auth { "local+mock" } else { "local+starknet-mainnet" },
        config.max_queue_per_peer,
        config.max_total_queue_bytes
    );

    let server = Arc::new(RelayServer::new_with_verifier(config, verifier));
    server.run().await?;
    Ok(())
}
