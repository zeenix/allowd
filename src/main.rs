//! allowd, an authorization daemon that is compatible with polkit.

mod authority;
mod cookie;
mod logind;
mod proc;
mod rules;
mod subject;
mod userdb;

use authority::{Authority, NAME, PATH};
use futures_util::StreamExt;
use std::{env, pin::pin, process::ExitCode};
use zbus::{
    Connection, connection,
    fdo::{DBusProxy, RequestNameFlags},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let replace = match (args.next(), args.next()) {
        (None, _) => false,
        (Some(arg), None) if arg == "--replace" => true,
        _ => {
            eprintln!("Usage: allowd [--replace]");
            return ExitCode::from(2);
        }
    };

    match serve(replace).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(zbus::Error::NameTaken) if replace => {
            eprintln!("{NAME} is taken, and its owner doesn't allow taking it over.");
            ExitCode::FAILURE
        }
        Err(zbus::Error::NameTaken) => {
            eprintln!("{NAME} is taken. Use --replace to take it over.");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("allowd: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Serves the authority on the system bus, until it loses its name.
///
/// Fails with [`zbus::Error::NameTaken`], without serving, if the name is taken, and either
/// `replace` is `false` or the owner doesn't allow taking it over. Fails, too, if the connection
/// to the bus is lost.
async fn serve(replace: bool) -> zbus::Result<()> {
    // Served from the start, as allowd can be started by the very call it's to answer (D-Bus
    // activation): an object server added once the connection is up could miss that call.
    let connection = connection::Builder::system()
        .serve_at(PATH, Authority::new(0, logind::NAME, userdb::SOCKET.into()))
        .build()
        .await?;
    // Before the name is requested, so that no agent registered through it leaves unseen.
    let departures = DBusProxy::new(&connection)
        .await?
        .receive_name_owner_changed_with_args(&[(2, "")])
        .await?;
    let authority = connection.object_server().interface(PATH).await?;

    // The departures are taken from here on, while the name is requested: the connection would
    // stop reading, the replies included, if too many of them were left waiting.
    tokio::select! {
        result = authority::forget_departed(departures, &authority) => {
            result.and_then(|()| Err(connection_lost()))
        }
        result = hold_name(&connection, replace) => result,
    }
}

/// Requests the authority's name on `connection`, and holds it until it's lost.
///
/// Fails as [`serve`] does.
async fn hold_name(connection: &Connection, replace: bool) -> zbus::Result<()> {
    // Before the request, so that no `NameLost` is missed.
    let dbus = DBusProxy::new(connection).await?;
    let mut lost = pin!(dbus.receive_name_lost().await?);

    let mut flags = RequestNameFlags::ALLOW_REPLACEMENT | RequestNameFlags::DO_NOT_QUEUE;
    if replace {
        flags |= RequestNameFlags::REPLACE_EXISTING;
    }
    // zbus fails with `NameTaken` for a name that is taken, and with `DO_NOT_QUEUE`, the request
    // isn't queued: once it succeeds, the name is the connection's.
    connection.request_name_with_flags(NAME, flags).await?;

    while let Some(signal) = lost.next().await {
        if signal.args()?.name == NAME {
            return Ok(());
        }
    }

    // The signals end with the connection.
    Err(connection_lost())
}

/// The error for a connection to the bus that is lost.
fn connection_lost() -> zbus::Error {
    zbus::Error::Failure("Lost the connection to the bus".into())
}

#[cfg(test)]
mod tests;
