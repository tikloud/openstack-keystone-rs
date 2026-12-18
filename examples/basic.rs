use std::sync::Arc;

use openstack_core::{Session, SessionConfig, StaticTokenProvider, TokenProvider};
use openstack_keystone::{Client, SERVICE_TYPES};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("OS_TOKEN")?;
    let endpoint = std::env::var("OS_ENDPOINT")?;
    let provider: Arc<dyn TokenProvider> = Arc::new(StaticTokenProvider::from_value(token));
    let config = SessionConfig {
        project_id: std::env::var("OS_PROJECT_ID").ok(),
        ..SessionConfig::default()
    };
    let session =
        Session::with_config(provider, config)?.with_endpoint(SERVICE_TYPES[0], &endpoint)?;
    let client = Client::new(session);
    let configuration = client.configuration().await?;
    println!(
        "{} is configured for {}",
        env!("CARGO_PKG_NAME"),
        configuration.base_path
    );
    Ok(())
}
