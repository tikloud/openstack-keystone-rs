//! Rust client for the OpenStack Identity (Keystone) API.
//!
//! The modules [`apis`] and [`models`] are generated from the vendored
//! OpenStack OpenAPI specification by OpenAPI Generator. Do not edit them by
//! hand; they are replaced by the regeneration workflow.
//!
//! [`Client`] adds the small hand-written layer needed to use the generated
//! operations with [`openstack_core::Session`]: endpoint discovery,
//! authentication headers, project scoping and a matching user agent.

#[allow(warnings)]
#[allow(clippy::all)]
pub mod apis;

#[allow(warnings)]
#[allow(clippy::all)]
pub mod models;

pub mod auth;
mod client;

pub use client::{Client, API_VERSION_PREFIX, SERVICE_TYPES};
pub use openstack_core::{
    AccessToken, Error, Session, SessionConfig, StaticTokenProvider, TokenProvider,
};
