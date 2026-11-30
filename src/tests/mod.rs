//! The tests, and the setup that they share.
//!
//! The tests run on the session bus, which they expect to be there (`dbus-run-session -- cargo
//! test` starts one where there's none) and share with each other and with whatever else is on
//! it. So they own no well-known names, and address each other by unique name.

mod agents;
mod authentication;
mod cancellation;
mod checks;
mod fake_logind;
pub mod fake_userdb;
mod properties;

use crate::authority::{Authority, PATH, forget_departed};
use fake_logind::{FakeLogind, FakeSession, FakeUser, Stall};
use fake_userdb::{GroupRecord, UserRecord};
use futures_util::{Stream, StreamExt};
use std::{
    fmt::Debug,
    fs,
    future::poll_fn,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    pin::{Pin, pin},
    process,
    sync::OnceLock,
    task::{Context, Poll, Waker},
};
use zbus::{
    Connection, MatchRule, Message, MessageStream, fdo::DBusProxy, message::Type, names::BusName,
    object_server::InterfaceRef,
};
use zbus_polkit::policykit1::{AuthorityProxy, Subject};

/// The uid that an authority under test trusts as root.
#[derive(Clone, Copy, Debug)]
pub enum Root {
    /// The uid of the test itself.
    Me,
    /// [`OTHER_UID`], so that a subject can be root while the test isn't.
    Other,
    /// A uid that no process has.
    Nobody,
}

/// A uid other than the test's, of the users of the fake logind.
pub const OTHER_UID: u32 = 4242;

/// The pids that the fake logind counts processes of, other than the test's own, which no process
/// can have, as they are above the kernel's limit: one in `c2`, and one under the manager of each
/// user, outside their sessions.
pub const PID_IN_C2: u32 = u32::MAX - 1;
pub const PID_OF_OWN_USER: u32 = u32::MAX - 2;
pub const PID_OF_OTHER_USER: u32 = u32::MAX - 3;

/// An authority and a fake logind served on the session bus, and a client connected to them.
///
/// The fake logind has two sessions: `c1` of the test's user, which holds the test process and is
/// its user's display session, and `c2` of [`OTHER_UID`], which holds [`PID_IN_C2`] and isn't its
/// user's display session. The bus's process and [`PID_OF_OWN_USER`] are under the manager of the
/// test's user, and [`PID_OF_OTHER_USER`] is under that of the other.
pub struct Setup {
    pub client: Connection,
    pub authority: InterfaceRef<Authority>,
    /// The name of the fake logind, to pass where logind's name goes.
    pub logind: BusName<'static>,
    /// The socket of the fake userdb (see [`userdb`]), to pass where userdb's socket goes.
    pub userdb: PathBuf,
    /// The stall of the fake logind's answers to `GetSessionByPID`.
    pub logind_stall: Stall,
    server: Connection,
    /// Keeps the fake logind served.
    _logind: Connection,
}

impl Setup {
    /// Serves an authority that trusts `root` and reaches the fake logind, on a connection of its
    /// own, without requesting its well-known name.
    pub async fn new(root: Root) -> Self {
        let root = match root {
            Root::Me => own_uid(),
            Root::Other => OTHER_UID,
            Root::Nobody => u32::MAX,
        };
        assert_ne!(own_uid(), OTHER_UID, "the test runs as the other user");
        let logind_stall = Stall::default();
        let fake_logind = FakeLogind::new(
            vec![
                FakeSession {
                    id: "c1",
                    uid: own_uid(),
                    pids: vec![process::id()],
                },
                FakeSession {
                    id: "c2",
                    uid: OTHER_UID,
                    pids: vec![PID_IN_C2],
                },
            ],
            vec![
                FakeUser {
                    uid: own_uid(),
                    display: Some("c1"),
                    pids: vec![bus_pid().await, PID_OF_OWN_USER],
                },
                FakeUser {
                    uid: OTHER_UID,
                    display: None,
                    pids: vec![PID_OF_OTHER_USER],
                },
            ],
            logind_stall.clone(),
        )
        .serve()
        .await
        .unwrap();
        let logind = BusName::from(fake_logind.unique_name().unwrap().to_owned());
        let userdb = userdb().to_owned();
        let server = Connection::session().await.unwrap();
        // Before the authority is served, so that no agent leaves unseen, and with the departures
        // taken from then on, as `main` takes them before it requests the name that agents reach
        // the authority at.
        let departures = DBusProxy::new(&server)
            .await
            .unwrap()
            .receive_name_owner_changed_with_args(&[(2, "")])
            .await
            .unwrap();
        server
            .object_server()
            .at(PATH, Authority::new(root, logind.clone(), userdb.clone()))
            .await
            .unwrap();
        let authority = server.object_server().interface(PATH).await.unwrap();
        tokio::spawn({
            let authority = authority.clone();

            async move { forget_departed(departures, &authority).await.unwrap() }
        });
        let client = Connection::session().await.unwrap();

        Self {
            client,
            authority,
            logind,
            userdb,
            logind_stall,
            server,
            _logind: fake_logind,
        }
    }

    /// A proxy of the authority, on the client.
    pub async fn proxy(&self) -> AuthorityProxy<'_> {
        self.proxy_on(&self.client).await
    }

    /// A proxy of the authority, on `connection`.
    pub async fn proxy_on(&self, connection: &Connection) -> AuthorityProxy<'static> {
        AuthorityProxy::builder(connection)
            .destination(self.server.unique_name().unwrap().clone())
            .build()
            .await
            .unwrap()
    }

    /// Another connection to the session bus.
    pub async fn connect(&self) -> Connection {
        Connection::session().await.unwrap()
    }
}

/// The socket of a fake userdb that the tests share, whose users are root, the test's and
/// [`OTHER_UID`], none of them a member of the `wheel` group, which it has: root alone is an
/// administrator.
pub fn userdb() -> &'static Path {
    static SOCKET: OnceLock<PathBuf> = OnceLock::new();

    SOCKET.get_or_init(|| {
        let user = |name, uid| UserRecord {
            name,
            uid,
            gid: uid,
        };
        let users = vec![
            user("root", 0),
            user("me", own_uid()),
            user("other", OTHER_UID),
        ];
        let wheel = GroupRecord {
            name: "wheel",
            gid: 10,
            members: vec![],
        };

        fake_userdb::serve(users, vec![wheel])
    })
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

/// A `system-bus-name` subject for the unique name of `connection`, as a service makes one for the
/// sender of a call that it gets.
pub fn bus_name_subject(connection: &Connection) -> Subject<'static> {
    let call = Message::method_call("/", "Frobnicate")
        .sender(connection.unique_name().unwrap())
        .build(&())
        .unwrap();

    Subject::new_for_message_header(&call.header())
        .unwrap()
        .try_into_owned()
        .unwrap()
}

/// Runs `check` until `until` is done, which must be before the check ends, and tells what `until`
/// came to.
pub async fn while_checking<F, U>(mut check: Pin<&mut F>, until: U) -> U::Output
where
    F: Future,
    F::Output: Debug,
    U: Future,
{
    let mut until = pin!(until);
    poll_fn(|cx| {
        if let Poll::Ready(result) = check.as_mut().poll(cx) {
            panic!("the check ended first: {result:?}");
        }

        until.as_mut().poll(cx)
    })
    .await
}

/// The next item of `stream`, if it's there already.
pub fn next_now<S>(stream: Pin<&mut S>) -> Option<S::Item>
where
    S: Stream,
{
    match stream.poll_next(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(item) => item,
        Poll::Pending => None,
    }
}

/// The calls of the method `member`, as they reach `connection`.
pub async fn calls(connection: &Connection, member: &'static str) -> MessageStream {
    let rule = MatchRule::builder()
        .msg_type(Type::MethodCall)
        .member(member)
        .build()
        .unwrap();

    MessageStream::for_match_rule(rule, connection, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn setups_with_any_root_serve_the_authority() {
    for root in [Root::Me, Root::Other, Root::Nobody] {
        let setup = Setup::new(root).await;

        assert_eq!(
            &*setup.proxy().await.backend_name().await.unwrap(),
            "allowd"
        );
    }
}

#[tokio::test]
async fn changed_reaches_the_client() {
    let setup = Setup::new(Root::Me).await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());

    Authority::changed(setup.authority.signal_emitter())
        .await
        .unwrap();
    changed.next().await.unwrap();
}

/// The pid of the session bus's process, the test's user's, which no session holds.
async fn bus_pid() -> u32 {
    let connection = Connection::session().await.unwrap();
    let credentials = connection.peer_creds().await.unwrap();

    credentials.process_id().expect("the bus gives no pid")
}
