use std::sync::Arc;

use openstack_core::{Error, Session};

use crate::apis::configuration::Configuration;

/// Service types accepted from a Keystone service catalog for Identity (Keystone).
pub const SERVICE_TYPES: &[&str] = &["identity"];

/// API version embedded in generated paths, when the service has one.
pub const API_VERSION_PREFIX: Option<&str> = Some("v3");

/// A small facade that binds generated operations to a shared
/// [`openstack_core::Session`].
#[derive(Clone)]
pub struct Client {
    session: Session,
}

impl Client {
    pub fn new(session: Session) -> Self {
        Self { session }
    }

    pub fn from_token(token: impl Into<String>) -> Result<Self, Error> {
        let provider = Arc::new(openstack_core::StaticTokenProvider::from_value(token));
        let session = Session::new(provider)?;
        Ok(Self::new(session))
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Resolve the base URL used by generated operations.
    pub async fn base_url(&self) -> Result<String, Error> {
        self.session
            .base_url(SERVICE_TYPES, API_VERSION_PREFIX)
            .await
    }

    /// Build an OpenAPI Generator configuration carrying the current token in
    /// `X-Auth-Token`. Pass this value to any function in [`crate::apis`].
    ///
    /// The generated `api_key` field is intentionally left unset: OpenAPI
    /// Generator cannot represent multiple Keystone `apiKey` schemes, so using
    /// it would attach the token to unrelated headers.
    pub async fn configuration(&self) -> Result<Configuration, Error> {
        let base_path = self.base_url().await?;
        let token = self.session.token().await?;
        let http = self.session.http_client_with_token(token.expose_secret())?;
        let mut configuration = Configuration::new();
        configuration.base_path = base_path;
        configuration.client = http;
        configuration.user_agent = Some(format!(
            "{}/{}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        ));
        configuration.api_key = None;
        configuration.basic_auth = None;
        configuration.oauth_access_token = None;
        configuration.bearer_access_token = None;
        Ok(configuration)
    }
}
