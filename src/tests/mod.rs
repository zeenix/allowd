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
use std::{
    fs,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    pin::pin,
};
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

/// The uid of the test, the owner of `/proc/self`.
pub fn own_uid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

/// A pidfd, and the pid, of the process at the bus's end of `connection`: the bus daemon, or
/// systemd where it listens for the bus. The process is the test's user's, as the tests that use
/// it expect.
pub async fn bus_pidfd(connection: &Connection) -> (OwnedFd, u32) {
    let credentials = connection.peer_creds().await.unwrap();
    let pidfd = credentials
        .process_fd()
        .expect("the bus gives no pidfd")
        .as_fd()
        .try_clone_to_owned()
        .unwrap();
    let pid = credentials.process_id().expect("the bus gives no pid");
    assert_eq!(
        credentials.unix_user_id(),
        Some(own_uid()),
        "the bus isn't the test's user's"
    );

    (pidfd, pid)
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
