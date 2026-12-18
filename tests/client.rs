use std::sync::Arc;

use openstack_core::{AccessToken, Session, SessionConfig, StaticTokenProvider, TokenProvider};
use openstack_keystone::{Client, API_VERSION_PREFIX, SERVICE_TYPES};

fn test_session() -> Session {
    let token = AccessToken::new(
        "test-token",
        chrono::Utc::now() + chrono::Duration::hours(1),
        Vec::new(),
    );
    let provider: Arc<dyn TokenProvider> = Arc::new(StaticTokenProvider::new(token));
    let config = SessionConfig {
        project_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        ..SessionConfig::default()
    };
    Session::with_config(provider, config).unwrap()
}

#[tokio::test]
async fn builds_configuration_with_auth_header() {
    let session = test_session()
        .with_endpoint(SERVICE_TYPES[0], "https://identity.example.com/v3")
        .unwrap();
    let client = Client::new(session);
    let configuration = client.configuration().await.unwrap();

    assert_eq!(configuration.base_path, "https://identity.example.com");
    assert_eq!(
        configuration.user_agent.as_deref(),
        Some(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
    );
    assert!(configuration.api_key.is_none());
    let _ = API_VERSION_PREFIX;
}
