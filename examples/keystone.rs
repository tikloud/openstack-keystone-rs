use std::sync::Arc;

use openstack_core::Session;
use openstack_keystone::auth::{KeystoneAuth, PasswordAuth};
use openstack_keystone::Client;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let auth_url = std::env::var("OS_AUTH_URL")?;
    let username = std::env::var("OS_USERNAME")?;
    let password = std::env::var("OS_PASSWORD")?;
    let project = std::env::var("OS_PROJECT_NAME")?;
    let user_domain = std::env::var("OS_USER_DOMAIN_NAME").unwrap_or_else(|_| "Default".into());
    let project_domain =
        std::env::var("OS_PROJECT_DOMAIN_NAME").unwrap_or_else(|_| "Default".into());

    let credentials = PasswordAuth::new(username, password)
        .user_domain_name(user_domain)
        .project(project, project_domain);
    let auth = Arc::new(KeystoneAuth::password(auth_url, credentials)?);
    let session = Session::new(auth)?;
    let token = session.token().await?;
    println!(
        "authenticated; token expires at {}; catalog has {} services",
        token.expires_at,
        token.catalog.len()
    );

    let client = Client::new(session);
    let configuration = client.configuration().await?;
    let catalog =
        openstack_keystone::apis::auth_api::auth_slash_catalog_get(&configuration).await?;
    println!(
        "generated Keystone operations target {}; catalog response has {} services",
        configuration.base_path,
        catalog.catalog.unwrap_or_default().len()
    );
    Ok(())
}
