//! A fake logind, for the tests that need sessions and users.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
};
use zbus::{
    Connection, DBusError, ObjectPath, OwnedObjectPath, connection, fdo::DBusProxy, message::Header,
};

/// A fake logind, serving the sessions and users that it's given.
pub struct FakeLogind {
    sessions: Vec<FakeSession>,
    users: Vec<FakeUser>,
    stall: Stall,
}

/// What the fake logind waits for before it answers its next `GetSessionByPID`, once a test arms
/// it: the test's way to act while a call that looks a process's session up is under way.
#[derive(Clone, Default)]
pub struct Stall(Arc<Mutex<Option<Until>>>);

/// What a [`Stall`] is armed with.
type Until = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A session of the fake logind.
pub struct FakeSession {
    /// The ID, as `GetSession` takes it.
    pub id: &'static str,
    /// The uid of the session's user.
    pub uid: u32,
    /// The pids of the processes in the session.
    pub pids: Vec<u32>,
}

/// A user of the fake logind.
pub struct FakeUser {
    /// The uid.
    pub uid: u32,
    /// The ID of the user's display session, if there's one.
    pub display: Option<&'static str>,
    /// The pids of the processes under the user's manager, outside its sessions.
    pub pids: Vec<u32>,
}

impl FakeLogind {
    /// A fake logind with the sessions and users, whose answers to `GetSessionByPID` wait for
    /// `stall`.
    pub fn new(sessions: Vec<FakeSession>, users: Vec<FakeUser>, stall: Stall) -> Self {
        Self {
            sessions,
            users,
            stall,
        }
    }

    /// Serves the manager, and the session and user objects, on a session bus connection of its
    /// own, which owns no name.
    pub async fn serve(self) -> zbus::Result<Connection> {
        let mut builder = connection::Builder::session();
        for session in &self.sessions {
            let object = FakeSessionObject {
                user: user_path(session.uid),
                uid: session.uid,
            };
            builder = builder.serve_at(session_path(session.id), object);
        }
        for user in &self.users {
            let display = match user.display {
                Some(id) => session_path(id),
                None => "/".to_owned(),
            };
            let object = FakeUserObject {
                display: OwnedObjectPath::try_from(display)?,
            };
            builder = builder.serve_at(user_path(user.uid), object);
        }

        builder.serve_at(PATH, self).build().await
    }
}

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl FakeLogind {
    async fn get_session(
        &self,
        id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<OwnedObjectPath, LogindError> {
        if matches!(id, "" | "self" | "auto") {
            return self
                .callers_session(id == "auto", connection, &header)
                .await;
        }
        match self.sessions.iter().find(|session| session.id == id) {
            Some(session) => Ok(path(session_path(session.id))),
            None => Err(LogindError::NoSuchSession(format!("No session '{id}'"))),
        }
    }

    #[zbus(name = "GetSessionByPID")]
    async fn get_session_by_pid(&self, pid: u32) -> Result<OwnedObjectPath, LogindError> {
        self.stall.wait().await;
        match self
            .sessions
            .iter()
            .find(|session| session.pids.contains(&pid))
        {
            Some(session) => Ok(path(session_path(session.id))),
            None => Err(LogindError::NoSessionForPID(format!(
                "Process {pid} is not part of any session"
            ))),
        }
    }

    /// The user of the session that holds the process, or of the manager that it runs under.
    #[zbus(name = "GetUserByPID")]
    async fn get_user_by_pid(&self, pid: u32) -> Result<OwnedObjectPath, LogindError> {
        let in_session = self
            .sessions
            .iter()
            .find(|session| session.pids.contains(&pid))
            .map(|session| session.uid);
        let under_manager = || {
            self.users
                .iter()
                .find(|user| user.pids.contains(&pid))
                .map(|user| user.uid)
        };

        match in_session.or_else(under_manager) {
            Some(uid) => Ok(path(user_path(uid))),
            None => Err(LogindError::NoUserForPID(format!(
                "PID {pid} does not belong to any logged in user or lingering user"
            ))),
        }
    }
}

impl FakeLogind {
    /// The session of the caller of the call with the given header, as logind tells it for the
    /// session ID `self`: the session that holds the caller's process or, with `display`, as for
    /// `auto`, else the display session of the caller's user.
    async fn callers_session(
        &self,
        display: bool,
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<OwnedObjectPath, LogindError> {
        let sender = header.sender().ok_or(zbus::Error::MissingField)?;
        let credentials = DBusProxy::new(connection)
            .await?
            .get_connection_credentials(sender.into())
            .await
            .map_err(zbus::Error::from)?;
        let own = credentials.process_id().and_then(|pid| {
            self.sessions
                .iter()
                .find(|session| session.pids.contains(&pid))
        });
        let id = match own {
            Some(session) => Some(session.id),
            None if display => credentials
                .unix_user_id()
                .and_then(|uid| self.users.iter().find(|user| user.uid == uid))
                .and_then(|user| user.display),
            None => None,
        };

        match id {
            Some(id) => Ok(path(session_path(id))),
            None => Err(LogindError::NoSessionForPID(
                "Caller does not belong to any known session".to_owned(),
            )),
        }
    }
}

impl Stall {
    /// Has the next answer to `GetSessionByPID` wait until `until` is done.
    pub fn arm<F>(&self, until: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        *self.0.lock().unwrap() = Some(Box::pin(until));
    }

    /// Waits until what the stall is armed with is done, and disarms it.
    async fn wait(&self) {
        let until = self.0.lock().unwrap().take();
        if let Some(until) = until {
            until.await;
        }
    }
}

/// The session object of the fake logind.
struct FakeSessionObject {
    uid: u32,
    user: String,
}

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl FakeSessionObject {
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (self.uid, path(self.user.clone()))
    }
}

/// The user object of the fake logind.
struct FakeUserObject {
    display: OwnedObjectPath,
}

#[zbus::interface(name = "org.freedesktop.login1.User")]
impl FakeUserObject {
    #[zbus(property)]
    fn display(&self) -> (String, OwnedObjectPath) {
        let id = match self.display.as_str() {
            "/" => "",
            path => path.rsplit('/').next().unwrap_or_default(),
        };

        (id.to_owned(), self.display.clone())
    }
}

/// The errors that logind replies with.
#[derive(DBusError, Debug)]
#[zbus(prefix = "org.freedesktop.login1")]
enum LogindError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NoSuchSession(String),
    NoSessionForPID(String),
    NoUserForPID(String),
}

/// The path of the session with the ID.
fn session_path(id: &str) -> String {
    format!("{PATH}/session/{id}")
}

/// The path of the user with the uid.
fn user_path(uid: u32) -> String {
    format!("{PATH}/user/_{uid}")
}

fn path(path: String) -> OwnedObjectPath {
    ObjectPath::try_from(path).unwrap().into()
}

/// The path that logind serves its manager at.
const PATH: ObjectPath<'static> = ObjectPath::from_static_str_unchecked("/org/freedesktop/login1");
