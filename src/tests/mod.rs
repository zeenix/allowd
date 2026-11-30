//! The tests, and the setup that they share.
//!
//! The tests run on the session bus, which they expect to be there (`dbus-run-session -- cargo
//! test` starts one where there's none) and share with each other and with whatever else is on
//! it. So they own no well-known names, and address each other by unique name.

pub mod fake_userdb;
mod properties;
mod stubs;

use crate::authority::{Authority, PATH};
use futures_util::StreamExt;
use std::pin::pin;
use zbus::{Connection, connection, object_server::InterfaceRef};
use zbus_polkit::policykit1::AuthorityProxy;

/// An authority served on the session bus, and a client connected to it.
pub struct Setup {
    pub client: Connection,
    pub authority: InterfaceRef<Authority>,
    server: Connection,
}

impl Setup {
    /// Serves an authority on a connection of its own, without requesting its well-known name.
    pub async fn new() -> Self {
        let server = connection::Builder::session()
            .serve_at(PATH, Authority)
            .build()
            .await
            .unwrap();
        let authority = server.object_server().interface(PATH).await.unwrap();
        let client = Connection::session().await.unwrap();

        Self {
            client,
            authority,
            server,
        }
    }

    /// A proxy of the authority, on the client.
    pub async fn proxy(&self) -> AuthorityProxy<'_> {
        AuthorityProxy::builder(&self.client)
            .destination(self.server.unique_name().unwrap().clone())
            .build()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn changed_reaches_the_client() {
    let setup = Setup::new().await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());

    Authority::changed(setup.authority.signal_emitter())
        .await
        .unwrap();
    changed.next().await.unwrap();
}
