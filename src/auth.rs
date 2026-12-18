use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use openstack_core::{AccessToken, CatalogService, Error, TokenProvider};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::Mutex;
use url::Url;

const REFRESH_LEEWAY: Duration = Duration::from_secs(60);

/// The user domain or ID used to identify a Keystone user.
#[derive(Debug, Clone)]
pub enum DomainRef {
    Id(String),
    Name(String),
}

impl DomainRef {
    fn to_json(&self) -> Value {
        match self {
            Self::Id(id) => json!({ "id": id }),
            Self::Name(name) => json!({ "name": name }),
        }
    }
}

/// Scope requested for a password-authenticated token.
#[derive(Debug, Clone)]
pub enum Scope {
    /// Project by ID (no domain required).
    ProjectId(String),
    /// Project by name inside a domain.
    ProjectName { name: String, domain: DomainRef },
    /// Domain scope.
    Domain(DomainRef),
}

impl Scope {
    fn to_json(&self) -> Value {
        match self {
            Self::ProjectId(id) => json!({ "project": { "id": id } }),
            Self::ProjectName { name, domain } => {
                json!({ "project": { "name": name, "domain": domain.to_json() } })
            }
            Self::Domain(domain) => json!({ "domain": domain.to_json() }),
        }
    }
}

/// Password authentication credentials for Keystone v3.
#[derive(Clone)]
pub struct PasswordAuth {
    user_name: Option<String>,
    user_id: Option<String>,
    password: SecretString,
    user_domain: Option<DomainRef>,
    scope: Option<Scope>,
}

impl PasswordAuth {
    /// Authenticate a user by name. Keystone requires the user's domain for
    /// name-based authentication; it defaults to `Default` and can be changed
    /// with [`PasswordAuth::user_domain_name`].
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            user_name: Some(username.into()),
            user_id: None,
            password: SecretString::new(password.into().into_boxed_str()),
            user_domain: Some(DomainRef::Name("Default".to_owned())),
            scope: None,
        }
    }

    /// Authenticate a user by ID. No user domain is sent.
    pub fn with_user_id(user_id: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            user_name: None,
            user_id: Some(user_id.into()),
            password: SecretString::new(password.into().into_boxed_str()),
            user_domain: None,
            scope: None,
        }
    }

    pub fn user_domain_name(mut self, domain: impl Into<String>) -> Self {
        self.user_domain = Some(DomainRef::Name(domain.into()));
        self
    }

    pub fn user_domain_id(mut self, domain_id: impl Into<String>) -> Self {
        self.user_domain = Some(DomainRef::Id(domain_id.into()));
        self
    }

    /// Scope to a project by ID.
    pub fn project_id(mut self, project_id: impl Into<String>) -> Self {
        self.scope = Some(Scope::ProjectId(project_id.into()));
        self
    }

    /// Scope to a project by name inside a domain. Use `"Default"` for the
    /// common default domain.
    pub fn project(
        mut self,
        project_name: impl Into<String>,
        project_domain: impl Into<String>,
    ) -> Self {
        self.scope = Some(Scope::ProjectName {
            name: project_name.into(),
            domain: DomainRef::Name(project_domain.into()),
        });
        self
    }

    /// Scope to a domain by ID.
    pub fn domain_id(mut self, domain_id: impl Into<String>) -> Self {
        self.scope = Some(Scope::Domain(DomainRef::Id(domain_id.into())));
        self
    }

    /// Scope to a domain by name.
    pub fn domain_name(mut self, domain_name: impl Into<String>) -> Self {
        self.scope = Some(Scope::Domain(DomainRef::Name(domain_name.into())));
        self
    }

    /// Remove any scope (unscoped token).
    pub fn unscoped(mut self) -> Self {
        self.scope = None;
        self
    }

    pub fn to_json(&self) -> Value {
        let mut user = Map::new();
        if let Some(name) = &self.user_name {
            user.insert("name".to_owned(), Value::String(name.clone()));
            if let Some(domain) = &self.user_domain {
                user.insert("domain".to_owned(), domain.to_json());
            }
        } else if let Some(id) = &self.user_id {
            user.insert("id".to_owned(), Value::String(id.clone()));
        }
        user.insert(
            "password".to_owned(),
            Value::String(self.password.expose_secret().to_owned()),
        );
        let user = Value::Object(user);
        let mut auth = json!({
            "identity": {
                "methods": ["password"],
                "password": { "user": user }
            }
        });
        if let Some(scope) = &self.scope {
            auth["scope"] = scope.to_json();
        }
        json!({ "auth": auth })
    }
}

impl fmt::Debug for PasswordAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordAuth")
            .field("user_name", &self.user_name)
            .field("user_id", &self.user_id)
            .field("password", &"[REDACTED]")
            .field("user_domain", &self.user_domain)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Application credential authentication for Keystone v3.
#[derive(Clone)]
pub struct ApplicationCredentialAuth {
    pub id: String,
    pub secret: SecretString,
}

impl ApplicationCredentialAuth {
    pub fn new(id: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            secret: SecretString::new(secret.into().into_boxed_str()),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "auth": {
                "identity": {
                    "methods": ["application_credential"],
                    "application_credential": {
                        "id": self.id,
                        "secret": self.secret.expose_secret()
                    }
                }
            }
        })
    }
}

impl fmt::Debug for ApplicationCredentialAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationCredentialAuth")
            .field("id", &self.id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone)]
enum Credentials {
    Password(PasswordAuth),
    ApplicationCredential(ApplicationCredentialAuth),
}

/// Keystone v3 authenticator implementing [`openstack_core::TokenProvider`].
///
/// The token is cached and refreshed shortly before it expires. Concurrent
/// callers serialize on one authentication attempt.
pub struct KeystoneAuth {
    tokens_url: String,
    credentials: Credentials,
    http: reqwest::Client,
    cache: Mutex<Option<AccessToken>>,
}

impl KeystoneAuth {
    /// Create a password authenticator. `auth_url` may be the Keystone root
    /// (`https://keystone:5000`) or a v3 endpoint (`https://keystone:5000/v3`).
    pub fn password(auth_url: impl AsRef<str>, credentials: PasswordAuth) -> Result<Self, Error> {
        Self::new(auth_url.as_ref(), Credentials::Password(credentials))
    }

    /// Create an application-credential authenticator.
    pub fn application_credential(
        auth_url: impl AsRef<str>,
        credentials: ApplicationCredentialAuth,
    ) -> Result<Self, Error> {
        Self::new(
            auth_url.as_ref(),
            Credentials::ApplicationCredential(credentials),
        )
    }

    fn new(auth_url: &str, credentials: Credentials) -> Result<Self, Error> {
        let base = auth_url.trim_end_matches('/');
        let tokens_url = if base.ends_with("/v3") {
            format!("{base}/auth/tokens")
        } else {
            format!("{base}/v3/auth/tokens")
        };
        Url::parse(&tokens_url)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("openstack-keystone-rs/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            tokens_url,
            credentials,
            http,
            cache: Mutex::new(None),
        })
    }

    pub fn tokens_url(&self) -> &str {
        &self.tokens_url
    }

    async fn fetch_token(&self) -> Result<AccessToken, Error> {
        let body = match &self.credentials {
            Credentials::Password(credentials) => credentials.to_json(),
            Credentials::ApplicationCredential(credentials) => credentials.to_json(),
        };
        let response = self
            .http
            .post(&self.tokens_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        let request_id = response
            .headers()
            .get("x-openstack-request-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let subject_token = response
            .headers()
            .get("x-subject-token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = response.bytes().await?;
        if !status.is_success() {
            let body = String::from_utf8_lossy(&bytes);
            return Err(openstack_core::ApiError::from_body(status, request_id, &body).into());
        }
        let subject_token = subject_token.ok_or_else(|| {
            Error::Protocol("Keystone response omitted the X-Subject-Token header".into())
        })?;
        let envelope: TokenEnvelope = serde_json::from_slice(&bytes)?;
        let body = envelope.token;
        let mut access = AccessToken::new(subject_token, body.expires_at, body.catalog);
        if let Some(issued_at) = body.issued_at {
            access = access.with_issued_at(issued_at);
        }
        if let Some(project) = body.project {
            access = access.with_project_id(project.id);
        }
        Ok(access)
    }
}

impl fmt::Debug for KeystoneAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeystoneAuth")
            .field("tokens_url", &self.tokens_url)
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

#[async_trait]
impl TokenProvider for KeystoneAuth {
    async fn token(&self) -> Result<AccessToken, Error> {
        let mut cached = self.cache.lock().await;
        if let Some(token) = cached.as_ref() {
            let leeway = chrono::Duration::from_std(REFRESH_LEEWAY)
                .unwrap_or_else(|_| chrono::Duration::seconds(60));
            if !token.is_expiring_within(leeway) {
                return Ok(token.clone());
            }
        }
        let token = self.fetch_token().await?;
        *cached = Some(token.clone());
        Ok(token)
    }

    async fn invalidate(&self, token: &str) {
        let mut cached = self.cache.lock().await;
        if cached
            .as_ref()
            .is_some_and(|current| current.expose_secret() == token)
        {
            *cached = None;
        }
    }
}

#[derive(Deserialize)]
struct TokenEnvelope {
    token: TokenBody,
}

#[derive(Deserialize)]
struct TokenBody {
    expires_at: DateTime<Utc>,
    #[serde(default)]
    issued_at: Option<DateTime<Utc>>,
    #[serde(default)]
    catalog: Vec<CatalogService>,
    #[serde(default)]
    project: Option<ProjectRef>,
}

#[derive(Deserialize)]
struct ProjectRef {
    id: String,
}
