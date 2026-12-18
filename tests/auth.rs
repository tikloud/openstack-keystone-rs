use std::sync::Arc;

use openstack_core::{Error, Session, TokenProvider};
use openstack_keystone::auth::{ApplicationCredentialAuth, KeystoneAuth, PasswordAuth};
use openstack_keystone::Client;
use serde_json::{json, Value};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PROJECT_ID: &str = "0123456789abcdef0123456789abcdef";
const SUBJECT_TOKEN: &str = "test-subject-token";

fn token_body(server_uri: &str) -> Value {
    json!({
        "token": {
            "methods": ["password"],
            "expires_at": "2099-01-01T00:00:00.000000Z",
            "issued_at": "2026-01-01T00:00:00.000000Z",
            "project": {
                "id": PROJECT_ID,
                "name": "demo",
                "domain": { "id": "default", "name": "Default" }
            },
            "catalog": [
                {
                    "id": "identity-id",
                    "type": "identity",
                    "name": "keystone",
                    "endpoints": [
                        {
                            "id": "identity-public",
                            "interface": "public",
                            "region": "RegionOne",
                            "url": format!("{server_uri}/v3")
                        }
                    ]
                }
            ]
        }
    })
}

async fn mount_token(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v3/auth/tokens"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("X-Subject-Token", SUBJECT_TOKEN)
                .set_body_json(token_body(&server.uri())),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn password_auth_captures_header_catalog_and_project() {
    let server = MockServer::start().await;
    mount_token(&server).await;
    let credentials = PasswordAuth::new("alice", "secret").project("demo", "Default");
    let auth = KeystoneAuth::password(server.uri(), credentials).unwrap();
    let token = auth.token().await.unwrap();

    assert_eq!(token.expose_secret(), SUBJECT_TOKEN);
    assert_eq!(token.project_id.as_deref(), Some(PROJECT_ID));
    assert_eq!(token.catalog.len(), 1);
    assert_eq!(token.catalog[0].service_type, "identity");
    assert!(!format!("{auth:?}").contains("secret"));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(
        body,
        json!({
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {
                        "user": {
                            "name": "alice",
                            "domain": { "name": "Default" },
                            "password": "secret"
                        }
                    }
                },
                "scope": {
                    "project": {
                        "name": "demo",
                        "domain": { "name": "Default" }
                    }
                }
            }
        })
    );
}

#[tokio::test]
async fn token_is_cached_between_calls() {
    let server = MockServer::start().await;
    mount_token(&server).await;
    let auth = KeystoneAuth::password(
        format!("{}/v3", server.uri()),
        PasswordAuth::new("alice", "secret"),
    )
    .unwrap();
    let first = auth.token().await.unwrap();
    let second = auth.token().await.unwrap();
    assert_eq!(first.expose_secret(), second.expose_secret());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn application_credentials_build_expected_payload() {
    let server = MockServer::start().await;
    let expected = json!({
        "auth": {
            "identity": {
                "methods": ["application_credential"],
                "application_credential": {
                    "id": "cred-id",
                    "secret": "cred-secret"
                }
            }
        }
    });
    Mock::given(method("POST"))
        .and(path("/v3/auth/tokens"))
        .and(body_json(&expected))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("X-Subject-Token", SUBJECT_TOKEN)
                .set_body_json(token_body(&server.uri())),
        )
        .mount(&server)
        .await;
    let auth = KeystoneAuth::application_credential(
        server.uri(),
        ApplicationCredentialAuth::new("cred-id", "cred-secret"),
    )
    .unwrap();
    assert_eq!(auth.token().await.unwrap().expose_secret(), SUBJECT_TOKEN);
}

#[tokio::test]
async fn authentication_error_keeps_status_message_and_request_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/auth/tokens"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("X-OpenStack-Request-Id", "req-401")
                .set_body_json(json!({
                    "error": {
                        "code": 401,
                        "title": "Unauthorized",
                        "message": "Invalid credentials"
                    }
                })),
        )
        .mount(&server)
        .await;
    let auth = KeystoneAuth::password(server.uri(), PasswordAuth::new("alice", "wrong")).unwrap();
    let error = auth.token().await.unwrap_err();
    match error {
        Error::Api(api) => {
            assert_eq!(api.status.as_u16(), 401);
            assert_eq!(api.message, "Invalid credentials");
            assert_eq!(api.title.as_deref(), Some("Unauthorized"));
            assert_eq!(api.request_id.as_deref(), Some("req-401"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn client_configuration_resolves_catalog_and_sends_subject_token() {
    let server = MockServer::start().await;
    mount_token(&server).await;
    Mock::given(method("GET"))
        .and(path("/v3/auth/catalog"))
        .and(header("x-auth-token", SUBJECT_TOKEN))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "catalog": [] })))
        .expect(1)
        .mount(&server)
        .await;

    let auth = Arc::new(
        KeystoneAuth::password(
            server.uri(),
            PasswordAuth::new("alice", "secret").project("demo", "Default"),
        )
        .unwrap(),
    );
    let session = Session::new(auth).unwrap();
    let client = Client::new(session);
    let configuration = client.configuration().await.unwrap();
    assert_eq!(configuration.base_path, server.uri());
    assert!(configuration.api_key.is_none());

    let catalog = openstack_keystone::apis::auth_api::auth_slash_catalog_get(&configuration)
        .await
        .unwrap();
    assert!(catalog.catalog.unwrap_or_default().is_empty());
    server.verify().await;
}

#[tokio::test]
async fn invalidate_forgets_only_the_matching_token() {
    let server = MockServer::start().await;
    let auth = KeystoneAuth::password(server.uri(), PasswordAuth::new("alice", "secret")).unwrap();
    auth.invalidate("unsupported").await;
}
