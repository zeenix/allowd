//! The callers of the authority, and the subjects that they ask about, resolved to the uids of
//! their users and, where there's one, their processes.

use crate::{logind, proc};
use std::{
    fmt, io,
    os::fd::{AsFd, BorrowedFd},
};
use zbus::{
    Connection, OwnedObjectPath,
    fdo::{ConnectionCredentials, DBusProxy},
    message::Header,
    names::{BusName, OwnedUniqueName, UniqueName},
};
use zbus_polkit::policykit1::{Error, Subject};

/// A process, told apart by its start time from those that had its pid before it or get it after
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// In clock ticks since boot.
    pub start_time: u64,
}

/// The sender of a method call.
pub struct Caller {
    /// The uid of its user.
    pub uid: u32,
    /// Its process, where the bus tells it, and it hasn't gone.
    pub process: Option<Process>,
    /// Its unique name.
    pub name: OwnedUniqueName,
}

/// The sender of the call with the given header, resolved as a `system-bus-name` subject is.
pub async fn caller(connection: &Connection, header: &Header<'_>) -> Result<Caller, Error> {
    let name = sender(header)?;
    let Resolved { uid, process, .. } = system_bus_name(connection, name).await?;

    Ok(Caller {
        uid,
        process,
        name: name.to_owned().into(),
    })
}

/// The unique name of the sender of the call with the given header.
pub fn sender<'h>(header: &'h Header<'_>) -> Result<&'h UniqueName<'h>, Error> {
    // The bus sets the sender of every call that it passes on.
    header
        .sender()
        .ok_or_else(|| Error::Failed("The call has no sender".into()))
}

/// A subject, resolved.
pub struct Resolved {
    /// The uid of the subject's user.
    ///
    /// For a `unix-process` subject, that's the uid that it came with, as in polkitd, whatever the
    /// uid of its process is now: taking that instead would authorize as root a process that,
    /// since its client vouched for it, has run a setuid-root program which then set its real uid
    /// to 0 (with `setuid(0)`, for instance).
    pub uid: u32,
    /// Whether `uid` is the current real uid of the subject's process.
    ///
    /// Only a `unix-process` subject comes with a uid, so the others always match.
    pub uid_matches: bool,
    /// The subject's process: that of a `unix-process` subject, or that of the connection of a
    /// `system-bus-name` subject, where the bus tells it, and it hasn't gone.
    pub process: Option<Process>,
    /// The session of a `unix-session` subject.
    pub session: Option<OwnedObjectPath>,
}

/// Resolves `subject`, through `/proc`, the bus or logind.
///
/// `logind` is the name that logind is reached at: [`logind::NAME`], except in tests.
pub async fn resolve(
    connection: &Connection,
    logind: &BusName<'_>,
    subject: &Subject<'_>,
) -> Result<Resolved, Error> {
    // A subject of a known kind whose details don't decode as those of its kind has none of them.
    match subject.kind() {
        "unix-process" => unix_process(&mut Live, subject),
        "system-bus-name" => {
            let Some(name) = subject.bus_name() else {
                return Err(malformed(subject));
            };
            // polkitd parses a subject's name as unique, and the error is one of getting the
            // subject; the caller's own is a unique one, which the bus sets.
            if !name.starts_with(':') {
                return Err(Error::Failed(
                    format!("{GETTING_SUBJECT}{}", not_unique(name)).into(),
                ));
            }

            system_bus_name(connection, name).await
        }
        "unix-session" => {
            let Some(id) = subject.session_id() else {
                return Err(malformed(subject));
            };

            unix_session(connection, logind, id).await
        }
        kind => Err(unknown_kind(kind)),
    }
}

/// polkitd's error for a subject of a kind that it doesn't know.
pub fn unknown_kind(kind: &str) -> Error {
    Error::Failed(format!("{GETTING_SUBJECT}Unknown subject of kind `{kind}'").into())
}

/// Fails, as for a subject of it, if `process` has gone, or another process has its pid now.
///
/// For what was looked up by its pid elsewhere, such as its session: the pid was the process's
/// throughout the lookup if it's still the process's after it, as a pid stays with its process
/// until the process is reaped.
pub fn ensure_unchanged(process: &Process) -> Result<(), Error> {
    let start_time = proc::start_time(process.pid).map_err(|e| unread(process.pid, e))?;
    if start_time != process.start_time {
        return Err(replaced(process.pid));
    }

    Ok(())
}

/// Resolves a `unix-process` subject, through `/proc`.
fn unix_process<P>(procfs: &mut P, subject: &Subject<'_>) -> Result<Resolved, Error>
where
    P: Procfs,
{
    // Its pidfd names the process, whatever pid or start time comes with it, as in polkitd.
    let named_by = match (subject.pidfd(), subject.pid()) {
        (Some(pidfd), _) => NamedBy::Pidfd(pidfd),
        (None, Some(pid)) => NamedBy::Pid(pid),
        // Neither came, or the details didn't decode as those of a `unix-process` subject.
        (None, None) => return Err(malformed(subject)),
    };
    // polkit's clients send -1 for a uid that they couldn't look up. polkitd looks a missing or -1
    // uid up in `/proc` for a pid, where allowd refuses the subject: the uid that its process has
    // then is no word of a client's, but whatever a setuid program may have set it to since.
    let Some(uid) = subject.uid().and_then(|uid| u32::try_from(uid).ok()) else {
        return Err(Error::Failed(
            "Unix process subject does not have uid set".into(),
        ));
    };
    let (process, real_uid) = match named_by {
        NamedBy::Pidfd(pidfd) => by_pidfd(procfs, pidfd, P::real_uid)?,
        NamedBy::Pid(pid) => {
            // And 0 for a start time that they couldn't look up, which polkitd then looks up
            // itself.
            let start_time = subject.start_time().filter(|&start_time| start_time != 0);

            by_pid(procfs, pid, start_time, P::real_uid)?
        }
    };

    Ok(Resolved {
        uid,
        uid_matches: real_uid == uid,
        process: Some(process),
        session: None,
    })
}

/// What names the process of a `unix-process` subject.
enum NamedBy<'a> {
    Pidfd(BorrowedFd<'a>),
    Pid(u32),
}

/// Resolves the `system-bus-name` subject of the given name, through the bus.
///
/// Only the unique names of connections are subjects: the bus would answer for whatever owns any
/// other name, itself included for `org.freedesktop.DBus`, which zbus takes for a unique name too,
/// as the bus sends its own messages as it.
async fn system_bus_name(
    connection: &Connection,
    name: &UniqueName<'_>,
) -> Result<Resolved, Error> {
    // As polkitd takes a unique name: one that starts with `:`.
    if !name.starts_with(':') {
        return Err(Error::Failed(not_unique(name).into()));
    }
    let credentials = DBusProxy::new(connection)
        .await?
        .get_connection_credentials(name.into())
        .await
        // The bus's own error, such as for a name that has left it, is passed on, as by polkitd.
        .map_err(zbus::Error::from)?;

    by_credentials(&mut Live, name, &credentials)
}

/// The connection with the given name, resolved by the credentials that the bus tells for it.
fn by_credentials<P>(
    procfs: &mut P,
    name: &UniqueName<'_>,
    credentials: &ConnectionCredentials,
) -> Result<Resolved, Error>
where
    P: Procfs,
{
    let Some(uid) = credentials.unix_user_id() else {
        return Err(Error::Failed(
            format!("No UnixUserID in the credentials of {name}").into(),
        ));
    };

    Ok(Resolved {
        uid,
        uid_matches: true,
        process: process_of(procfs, credentials)?,
        session: None,
    })
}

/// The process of the connection with the given credentials: that of their `ProcessFD`, where the
/// bus gives one, else that of their `ProcessID`, else none.
///
/// A connection whose process has gone has none either, rather than failing: a connection can
/// outlive the process that opened it, which passed it on to a child, and the bus still tells its
/// uid.
fn process_of<P>(
    procfs: &mut P,
    credentials: &ConnectionCredentials,
) -> Result<Option<Process>, Error>
where
    P: Procfs,
{
    let process = match (credentials.process_fd(), credentials.process_id()) {
        // Nothing else to read of the process: its uid is the one that the bus tells.
        (Some(pidfd), _) => {
            by_pidfd(procfs, pidfd.as_fd(), |_, _| Ok(())).map(|(process, ())| process)
        }
        // Whichever process has the pid by now, as in polkitd: a bus that gives no pidfd gives
        // nothing better.
        (None, Some(pid)) => procfs
            .start_time(pid)
            .map(|start_time| Process { pid, start_time })
            .map_err(|e| unread(pid, e)),
        (None, None) => return Ok(None),
    };

    match process {
        Ok(process) => Ok(Some(process)),
        Err(Unread::Gone(_)) => Ok(None),
        Err(Unread::Failed(e)) => Err(e),
    }
}

/// Resolves a `unix-session` subject with the given ID, through logind.
async fn unix_session(
    connection: &Connection,
    logind: &BusName<'_>,
    id: &str,
) -> Result<Resolved, Error> {
    // logind takes these for sessions of its own caller, which is allowd, not the subject.
    if matches!(id, "" | "self" | "auto") {
        return Err(session_error(format_args!(
            "logind resolves `{id}' relative to its caller"
        )));
    }
    let session = logind::session(connection, logind, id)
        .await
        .map_err(session_error)?;
    let uid = logind::session_uid(connection, logind, &session)
        .await
        .map_err(session_error)?;

    Ok(Resolved {
        uid,
        uid_matches: true,
        process: None,
        session: Some(session),
    })
}

/// The process that `pidfd` refers to, and what `read` reads of it.
///
/// `/proc` is read by the pid that the pidfd gives, which the pidfd must still give after the
/// reads: the process had the pid throughout then, so the reads were of it, as a pid can't go to
/// another process before its process is reaped.
fn by_pidfd<P, T, F>(procfs: &mut P, pidfd: BorrowedFd<'_>, read: F) -> Result<(Process, T), Unread>
where
    P: Procfs,
    F: FnOnce(&mut P, u32) -> io::Result<T>,
{
    // The process has been reaped, or is outside allowd's pid namespace.
    let Some(pid) = procfs.pidfd_pid(pidfd).map_err(unread_pidfd)? else {
        return Err(Unread::Gone(None));
    };
    let start_time = procfs.start_time(pid).map_err(|e| unread(pid, e))?;
    let read = bracketed(procfs, pid, start_time, read)?;
    if procfs.pidfd_pid(pidfd).map_err(unread_pidfd)? != Some(pid) {
        return Err(Unread::Gone(Some(pid)));
    }

    Ok((Process { pid, start_time }, read))
}

/// The process with the given pid, and what `read` reads of it.
///
/// With a `start_time`, the process must have started then. Without, it's the process that has the
/// pid as the reads begin.
fn by_pid<P, T, F>(
    procfs: &mut P,
    pid: u32,
    start_time: Option<u64>,
    read: F,
) -> Result<(Process, T), Unread>
where
    P: Procfs,
    F: FnOnce(&mut P, u32) -> io::Result<T>,
{
    let start_time = match start_time {
        Some(start_time) => start_time,
        None => procfs.start_time(pid).map_err(|e| unread(pid, e))?,
    };
    let read = bracketed(procfs, pid, start_time, read)?;

    Ok((Process { pid, start_time }, read))
}

/// What `read` reads of the process with the given pid, which has the given start time.
///
/// `start_time` must have been read before the call, or come from the subject's client, which
/// stands in for that read in polkitd too. `read` reads whichever process has the pid at the time,
/// so the pid's start time is read again after it, as in polkitd, and must still be `start_time`:
/// a process that took the pid over in between would have a later one.
fn bracketed<P, T, F>(procfs: &mut P, pid: u32, start_time: u64, read: F) -> Result<T, Unread>
where
    P: Procfs,
    F: FnOnce(&mut P, u32) -> io::Result<T>,
{
    let read = read(procfs, pid).map_err(|e| unread(pid, e))?;
    if procfs.start_time(pid).map_err(|e| unread(pid, e))? != start_time {
        return Err(Unread::Failed(replaced(pid)));
    }

    Ok(read)
}

/// The reads of `/proc` that tell a process, which tests script.
trait Procfs {
    /// Same as [`proc::pidfd_pid`].
    fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>>;

    /// Same as [`proc::start_time`].
    fn start_time(&mut self, pid: u32) -> io::Result<u64>;

    /// Same as [`proc::real_uid`].
    fn real_uid(&mut self, pid: u32) -> io::Result<u32>;
}

/// `/proc` itself.
struct Live;

impl Procfs for Live {
    fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
        proc::pidfd_pid(pidfd)
    }

    fn start_time(&mut self, pid: u32) -> io::Result<u64> {
        proc::start_time(pid)
    }

    fn real_uid(&mut self, pid: u32) -> io::Result<u32> {
        proc::real_uid(pid)
    }
}

/// Why a process couldn't be read.
enum Unread {
    /// The process has gone, with the pid that it had, where that's known.
    Gone(Option<u32>),
    /// Anything else, as the error that it is.
    Failed(Error),
}

impl From<Unread> for Error {
    /// The error for a subject whose process couldn't be read: unlike for a connection, a process
    /// that has gone is an error too, as the subject is nothing but the process.
    fn from(unread: Unread) -> Self {
        match unread {
            Unread::Gone(None) => Error::Failed("Process not found".into()),
            Unread::Gone(Some(pid)) => {
                Error::Failed(format!("Process with PID {pid} not found").into())
            }
            Unread::Failed(e) => e,
        }
    }
}

/// Why reading the process with the given pid in `/proc` failed with `e`.
fn unread(pid: u32, e: io::Error) -> Unread {
    match e.kind() {
        // `/proc` shows a process until it's reaped, a zombie included.
        io::ErrorKind::NotFound => Unread::Gone(Some(pid)),
        _ => Unread::Failed(Error::Failed(
            format!("Cannot read process with PID {pid}: {e}").into(),
        )),
    }
}

/// Why reading a pidfd in `/proc` failed with `e`.
fn unread_pidfd(e: io::Error) -> Unread {
    Unread::Failed(Error::Failed(format!("Cannot read the pidfd: {e}").into()))
}

/// polkitd's error for a pid whose process doesn't have the start time that it should.
fn replaced(pid: u32) -> Error {
    Error::Failed(format!("process with PID {pid} has been replaced").into())
}

/// The error for a subject of a known kind without the details of its kind.
fn malformed(subject: &Subject<'_>) -> Error {
    Error::Failed(format!("{GETTING_SUBJECT}Error parsing {} subject", subject.kind()).into())
}

/// polkitd's message for a `system-bus-name` subject whose name isn't the unique name of a
/// connection.
fn not_unique(name: &UniqueName<'_>) -> String {
    format!("Error parsing system-bus-name subject: `{name}' is not a valid unique name")
}

/// The error for a session that logind couldn't tell the user of, for `cause`.
fn session_error<C>(cause: C) -> Error
where
    C: fmt::Display,
{
    Error::Failed(format!("Error getting uid for session: {cause}").into())
}

/// What polkitd's errors for subjects that it can't parse start with.
const GETTING_SUBJECT: &str = "Error getting subject: ";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{OTHER_UID, Root, Setup, bus_name_subject, bus_pidfd, own_uid};
    use futures_util::StreamExt;
    use std::{
        collections::HashMap,
        fs::File,
        os::fd::{AsRawFd, RawFd},
        pin::pin,
        process, vec,
    };
    use zbus::{
        DBusError, Fd, Message, Variant,
        wire::{LE, serialized::Context, to_bytes},
    };

    #[tokio::test]
    async fn the_caller_is_the_sender() {
        let setup = Setup::new(Root::Me).await;
        let name = setup.client.unique_name().unwrap();
        let call = Message::method_call("/", "CheckAuthorization")
            .sender(name)
            .build(&())
            .unwrap();

        let caller = caller(&setup.client, &call.header()).await.unwrap();

        assert_eq!(caller.uid, own_uid());
        assert_eq!(caller.process, Some(process_with(process::id())));
        assert_eq!(caller.name, *name);
    }

    #[tokio::test]
    async fn a_call_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let call = Message::method_call("/", "CheckAuthorization")
            .build(&())
            .unwrap();

        let error = caller(&setup.client, &call.header()).await.err();

        assert_eq!(error, Some(failed("The call has no sender")));
    }

    #[tokio::test]
    async fn a_caller_must_be_a_connection() {
        let setup = Setup::new(Root::Me).await;
        // The name that the bus sends its own messages as, which zbus takes for a unique one.
        let call = Message::method_call("/", "CheckAuthorization")
            .sender("org.freedesktop.DBus")
            .build(&())
            .unwrap();

        let error = caller(&setup.client, &call.header()).await.err();

        assert_eq!(
            error,
            Some(failed(
                "Error parsing system-bus-name subject: `org.freedesktop.DBus' is not a valid \
                 unique name"
            ))
        );
    }

    #[tokio::test]
    async fn a_process_by_pid_resolves() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_process_without_start_time_resolves() {
        let setup = Setup::new(Root::Me).await;
        let (pid, uid) = (process::id(), own_uid().cast_signed());
        // Without a start time, and with 0, which polkit's clients send for one that they couldn't
        // look up.
        let subjects = [
            received(
                "unix-process",
                [("pid", Variant::from(pid)), ("uid", Variant::from(uid))],
            ),
            Subject::new_for_pid(pid, Some(0), Some(uid)).unwrap(),
        ];

        for subject in &subjects {
            let resolved = resolve(&setup.client, &setup.logind, subject)
                .await
                .unwrap();

            assert_eq!(resolved.uid, own_uid());
            assert!(resolved.uid_matches);
            assert_eq!(resolved.process, Some(process_with(pid)));
            assert_eq!(resolved.session, None);
        }
    }

    #[tokio::test]
    async fn a_process_with_another_uid_does_not_match() {
        let setup = Setup::new(Root::Me).await;
        let subject =
            Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap();

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, OTHER_UID);
        assert!(!resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_replaced_process_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        // Any start time but this process's.
        let start_time = proc::start_time(pid).unwrap() + 1;
        let subject =
            Subject::new_for_pid(pid, Some(start_time), Some(own_uid().cast_signed())).unwrap();

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        assert_eq!(
            error,
            Some(failed(&format!("process with PID {pid} has been replaced")))
        );
    }

    #[tokio::test]
    async fn a_gone_process_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = u32::MAX;
        // With a start time and a uid, the subject is made without a look at `/proc`.
        let subject = Subject::new_for_pid(pid, Some(1), Some(own_uid().cast_signed())).unwrap();

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        assert_eq!(
            error,
            Some(failed(&format!("Process with PID {pid} not found")))
        );
    }

    #[test]
    fn a_process_that_is_still_there_is_unchanged() {
        assert_eq!(ensure_unchanged(&process_with(process::id())), Ok(()));
    }

    #[test]
    fn a_process_whose_pid_has_another_start_time_has_been_replaced() {
        let pid = process::id();
        let process = Process {
            pid,
            start_time: proc::start_time(pid).unwrap() + 1,
        };

        assert_eq!(
            ensure_unchanged(&process),
            Err(failed(&format!("process with PID {pid} has been replaced")))
        );
    }

    #[test]
    fn a_process_that_has_gone_is_not_found() {
        let pid = u32::MAX;
        let process = Process { pid, start_time: 1 };

        assert_eq!(
            ensure_unchanged(&process),
            Err(failed(&format!("Process with PID {pid} not found")))
        );
    }

    #[tokio::test]
    async fn a_process_without_uid_fails() {
        let setup = Setup::new(Root::Me).await;
        let pid = process::id();
        let start_time = proc::start_time(pid).unwrap();
        // Without a uid, with -1, which polkit's clients send for one they couldn't look up, and
        // with other negative ones.
        let subjects = [
            received(
                "unix-process",
                [
                    ("pid", Variant::from(pid)),
                    ("start-time", Variant::from(start_time)),
                ],
            ),
            Subject::new_for_pid(pid, Some(start_time), Some(-1)).unwrap(),
            Subject::new_for_pid(pid, Some(start_time), Some(-2)).unwrap(),
            Subject::new_for_pid(pid, Some(start_time), Some(i32::MIN)).unwrap(),
        ];

        for subject in &subjects {
            let error = resolve(&setup.client, &setup.logind, subject).await.err();

            assert_eq!(
                error,
                Some(failed("Unix process subject does not have uid set"))
            );
        }
    }

    #[tokio::test]
    async fn a_process_without_pid_or_pidfd_fails() {
        let setup = Setup::new(Root::Me).await;
        let uid = own_uid().cast_signed();
        // With a uid alone, and with a pid that doesn't decode as one, which leaves the subject
        // without any of its details, its uid included.
        let subjects = [
            received("unix-process", [("uid", Variant::from(uid))]),
            received(
                "unix-process",
                [("pid", Variant::from("1")), ("uid", Variant::from(uid))],
            ),
        ];

        for subject in &subjects {
            let error = resolve(&setup.client, &setup.logind, subject).await.err();

            assert_eq!(
                error,
                Some(failed(
                    "Error getting subject: Error parsing unix-process subject"
                ))
            );
        }
    }

    #[tokio::test]
    async fn a_process_by_pidfd_resolves() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        let subject = Subject::new_for_owner(pidfd, own_uid().cast_signed());

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(pid)));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_start_time_passed_with_a_pidfd_is_ignored() {
        let setup = Setup::new(Root::Me).await;
        let (pidfd, pid) = bus_pidfd(&setup.client).await;
        // As a client in a time namespace may see it.
        let start_time = proc::start_time(pid).unwrap() + 1;
        let subject = received(
            "unix-process",
            [
                ("pidfd", Variant::from(Fd::from(&pidfd))),
                ("start-time", Variant::from(start_time)),
                ("uid", Variant::from(own_uid().cast_signed())),
            ],
        );

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(pid)));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_file_cannot_pass_for_a_pidfd() {
        let setup = Setup::new(Root::Me).await;
        let file = File::open("/dev/null").unwrap();
        // With the pid of this process, which mustn't stand in for the pidfd's.
        let subject = received(
            "unix-process",
            [
                ("pidfd", Variant::from(Fd::from(&file))),
                ("pid", Variant::from(process::id())),
                ("uid", Variant::from(own_uid().cast_signed())),
            ],
        );

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        assert_eq!(error, Some(failed("Cannot read the pidfd: not a pidfd")));
    }

    #[tokio::test]
    async fn a_bus_name_resolves_through_the_bus() {
        let setup = Setup::new(Root::Me).await;
        let subject = bus_name_subject(&setup.client);

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, own_uid());
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, Some(process_with(process::id())));
        assert_eq!(resolved.session, None);
    }

    #[tokio::test]
    async fn a_bus_name_must_be_unique() {
        let setup = Setup::new(Root::Me).await;
        // The bus tells the credentials of a well-known name's owner too, and its own for its own
        // name, which zbus takes for a unique one, as the sender of the bus's messages.
        let cases = [
            (
                "org.freedesktop.login1",
                "Error getting subject: Error parsing system-bus-name subject",
            ),
            (
                "org.freedesktop.DBus",
                "Error getting subject: Error parsing system-bus-name subject: \
                 `org.freedesktop.DBus' is not a valid unique name",
            ),
        ];

        for (name, message) in cases {
            let subject = received("system-bus-name", [("name", Variant::from(name))]);

            let error = resolve(&setup.client, &setup.logind, &subject).await.err();

            assert_eq!(error, Some(failed(message)), "{name}");
        }
    }

    #[tokio::test]
    async fn a_bus_name_that_has_left_fails() {
        let setup = Setup::new(Root::Me).await;
        let leaving = setup.connect().await;
        let name = leaving.unique_name().unwrap().clone();
        let subject = bus_name_subject(&leaving);
        let dbus = DBusProxy::new(&setup.client).await.unwrap();
        let mut left = pin!(
            dbus.receive_name_owner_changed_with_args(&[(0, name.as_str()), (2, "")])
                .await
                .unwrap()
        );
        leaving.close().await.unwrap();
        // Once the bus has let the name go.
        left.next().await.unwrap();

        let error = resolve(&setup.client, &setup.logind, &subject)
            .await
            .err()
            .unwrap();

        // The bus's own error, passed on.
        assert_eq!(error.name(), "org.freedesktop.DBus.Error.NameHasNoOwner");
    }

    #[test]
    fn credentials_without_a_uid_fail() {
        let name = UniqueName::try_from(":1.42").unwrap();
        let credentials = ConnectionCredentials::default().set_process_id(process::id());

        let error = by_credentials(&mut Live, &name, &credentials).err();

        assert_eq!(
            error,
            Some(failed("No UnixUserID in the credentials of :1.42"))
        );
    }

    #[tokio::test]
    async fn a_session_resolves_through_logind() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_unix_session("c2");

        let resolved = resolve(&setup.client, &setup.logind, &subject)
            .await
            .unwrap();

        assert_eq!(resolved.uid, OTHER_UID);
        assert!(resolved.uid_matches);
        assert_eq!(resolved.process, None);
        assert_eq!(
            resolved.session.unwrap().as_str(),
            "/org/freedesktop/login1/session/c2"
        );
    }

    #[tokio::test]
    async fn an_unknown_session_fails() {
        let setup = Setup::new(Root::Me).await;
        let subject = Subject::new_for_unix_session("c9");

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        let Some(Error::Failed(message)) = error else {
            panic!("expected a failure, got {error:?}");
        };
        assert!(
            message.starts_with("Error getting uid for session"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_session_without_id_fails() {
        let setup = Setup::new(Root::Me).await;
        let subject = received("unix-session", []);

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        assert_eq!(
            error,
            Some(failed(
                "Error getting subject: Error parsing unix-session subject"
            ))
        );
    }

    #[tokio::test]
    async fn sessions_relative_to_the_caller_are_refused() {
        let setup = Setup::new(Root::Me).await;

        // As logind does, the fake one takes them for sessions of its own caller, and finds the
        // test's.
        for id in ["", "self", "auto"] {
            let subject = Subject::new_for_unix_session(id);

            let error = resolve(&setup.client, &setup.logind, &subject).await.err();

            let message = format!(
                "Error getting uid for session: logind resolves `{id}' relative to its caller"
            );
            assert_eq!(error, Some(failed(&message)), "{id}");
        }
    }

    #[tokio::test]
    async fn an_unknown_kind_fails() {
        let setup = Setup::new(Root::Me).await;
        // The kind of an identity, not of a subject.
        let subject = received("unix-user", [("uid", Variant::from(0u32))]);

        let error = resolve(&setup.client, &setup.logind, &subject).await.err();

        assert_eq!(
            error,
            Some(failed(
                "Error getting subject: Unknown subject of kind `unix-user'"
            ))
        );
    }

    #[tokio::test]
    async fn a_process_fd_comes_before_the_process_id() {
        let connection = Connection::session().await.unwrap();
        let (pidfd, pid) = bus_pidfd(&connection).await;
        let credentials = ConnectionCredentials::default()
            .set_process_fd(pidfd.into())
            .set_process_id(process::id());

        assert_eq!(
            process_of(&mut Live, &credentials).unwrap(),
            Some(process_with(pid))
        );
    }

    #[test]
    fn a_process_id_will_do() {
        let credentials = ConnectionCredentials::default().set_process_id(process::id());

        assert_eq!(
            process_of(&mut Live, &credentials).unwrap(),
            Some(process_with(process::id()))
        );
    }

    #[test]
    fn a_process_id_that_has_gone_gives_no_process() {
        let credentials = ConnectionCredentials::default().set_process_id(u32::MAX);

        assert_eq!(process_of(&mut Live, &credentials).unwrap(), None);
    }

    #[test]
    fn a_process_fd_that_fails_does_not_fall_back() {
        // With the pid of this process, which mustn't stand in for the `ProcessFD`'s.
        let credentials = ConnectionCredentials::default()
            .set_process_fd(not_a_pidfd())
            .set_process_id(process::id());

        let error = process_of(&mut Live, &credentials).err();

        assert_eq!(error, Some(failed("Cannot read the pidfd: not a pidfd")));
    }

    #[test]
    fn a_subject_whose_process_goes_fails() {
        let file = File::open("/dev/null").unwrap();
        let subject = Subject::new_for_owner(&file, UID.cast_signed());

        for (mut procfs, message) in goings() {
            let error = unix_process(&mut procfs, &subject).err();

            assert_eq!(error, Some(failed(&message)));
        }
    }

    #[test]
    fn a_connection_whose_process_goes_has_none() {
        let name = UniqueName::try_from(":1.42").unwrap();

        for (mut procfs, _) in goings() {
            // With the pid of this process, which mustn't stand in for the `ProcessFD`'s.
            let credentials = ConnectionCredentials::default()
                .set_unix_user_id(UID)
                .set_process_fd(not_a_pidfd())
                .set_process_id(process::id());

            let resolved = by_credentials(&mut procfs, &name, &credentials).unwrap();

            assert_eq!(resolved.uid, UID);
            assert!(resolved.uid_matches);
            assert_eq!(resolved.process, None);
            assert_eq!(resolved.session, None);
        }
    }

    #[test]
    fn a_connection_whose_process_reads_malformed_fails() {
        // Its start time reads, and then a file that doesn't parse.
        let mut procfs = Scripted::new(vec![Some(PID), Some(PID)], 1, io::ErrorKind::InvalidData);
        let credentials = ConnectionCredentials::default().set_process_fd(not_a_pidfd());

        let error = process_of(&mut procfs, &credentials).err();

        let message = format!("Cannot read process with PID {PID}: invalid data");
        assert_eq!(error, Some(failed(&message)));
    }

    #[test]
    fn a_pidfd_subject_is_read_in_order() {
        let file = File::open("/dev/null").unwrap();
        let subject = Subject::new_for_owner(&file, UID.cast_signed());
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let resolved = unix_process(&mut procfs, &subject).unwrap();

        assert_eq!(resolved.process, Some(scripted_process()));
        // The pidfd gives the pid before the reads of `/proc` and still after them, and the
        // start time is read before and after the uid.
        let pidfd = file.as_raw_fd();
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdPid(pidfd),
                Call::StartTime(PID),
                Call::RealUid(PID),
                Call::StartTime(PID),
                Call::PidfdPid(pidfd),
            ]
        );
    }

    #[test]
    fn a_process_fd_is_read_in_order() {
        let credentials = ConnectionCredentials::default().set_process_fd(not_a_pidfd());
        let pidfd = credentials.process_fd().unwrap().as_fd().as_raw_fd();
        let mut procfs = Scripted::new(
            vec![Some(PID), Some(PID)],
            usize::MAX,
            io::ErrorKind::NotFound,
        );

        let process = process_of(&mut procfs, &credentials).unwrap();

        assert_eq!(process, Some(scripted_process()));
        // As for a subject's pidfd, without the read of the uid, which the bus tells.
        assert_eq!(
            procfs.calls,
            [
                Call::PidfdPid(pidfd),
                Call::StartTime(PID),
                Call::StartTime(PID),
                Call::PidfdPid(pidfd),
            ]
        );
    }

    #[test]
    fn a_pid_subject_is_read_in_order() {
        let cases = [
            // Without a start time, which is read before the uid then, as well as after it.
            (
                0,
                vec![
                    Call::StartTime(PID),
                    Call::RealUid(PID),
                    Call::StartTime(PID),
                ],
            ),
            // With one from the client, which stands in for the read before the uid.
            (START_TIME, vec![Call::RealUid(PID), Call::StartTime(PID)]),
        ];

        for (start_time, calls) in cases {
            let subject =
                Subject::new_for_pid(PID, Some(start_time), Some(UID.cast_signed())).unwrap();
            let mut procfs = Scripted::new(Vec::new(), usize::MAX, io::ErrorKind::NotFound);

            let resolved = unix_process(&mut procfs, &subject).unwrap();

            assert_eq!(resolved.process, Some(scripted_process()));
            assert_eq!(procfs.calls, calls, "{start_time}");
        }
    }

    /// The ways that the process of a pidfd goes while it's read, each as `/proc` shows it, and
    /// with the error that a subject fails with for it.
    fn goings() -> [(Scripted, String); 3] {
        let gone = io::ErrorKind::NotFound;

        [
            // Before the first look at its pidfd.
            (
                Scripted::new(vec![None], usize::MAX, gone),
                "Process not found".to_owned(),
            ),
            // Between the reads of `/proc` and the last look at its pidfd.
            (
                Scripted::new(vec![Some(PID), None], usize::MAX, gone),
                format!("Process with PID {PID} not found"),
            ),
            // Between the reads of `/proc`, once its start time is read.
            (
                Scripted::new(vec![Some(PID), Some(PID)], 1, gone),
                format!("Process with PID {PID} not found"),
            ),
        ]
    }

    /// A file that a test passes for a pidfd.
    fn not_a_pidfd() -> zbus::OwnedFd {
        std::os::fd::OwnedFd::from(File::open("/dev/null").unwrap()).into()
    }

    /// The process that [`Scripted`] shows.
    fn scripted_process() -> Process {
        Process {
            pid: PID,
            start_time: START_TIME,
        }
    }

    /// The process that has the pid now.
    fn process_with(pid: u32) -> Process {
        Process {
            pid,
            start_time: proc::start_time(pid).unwrap(),
        }
    }

    /// The subject of the given kind and details, as a call brings it.
    fn received<const N: usize>(kind: &str, details: [(&str, Variant<'_>); N]) -> Subject<'static> {
        let encoded = to_bytes(Context::new(LE, 0), &(kind, HashMap::from(details))).unwrap();
        let (subject, _): (Subject<'_>, _) = encoded.deserialize().unwrap();

        subject.try_into_owned().unwrap()
    }

    /// A `Failed` error with the given message.
    fn failed(message: &str) -> Error {
        Error::Failed(message.into())
    }

    /// A `/proc` that a test scripts: each look at a pidfd gives the next of the pids given, and
    /// the process with [`PID`] can be read as many times as given, and fails with an error of the
    /// given kind after that.
    struct Scripted {
        looks: vec::IntoIter<Option<u32>>,
        reads: usize,
        then: io::ErrorKind,
        /// The calls that it got, in order.
        calls: Vec<Call>,
    }

    impl Scripted {
        fn new(looks: Vec<Option<u32>>, reads: usize, then: io::ErrorKind) -> Self {
            Self {
                looks: looks.into_iter(),
                reads,
                then,
                calls: Vec::new(),
            }
        }

        /// A read of the process with the given pid, which must be [`PID`].
        fn read(&mut self, pid: u32) -> io::Result<()> {
            assert_eq!(pid, PID, "a read of another process");
            let Some(reads) = self.reads.checked_sub(1) else {
                return Err(self.then.into());
            };
            self.reads = reads;

            Ok(())
        }
    }

    impl Procfs for Scripted {
        fn pidfd_pid(&mut self, pidfd: BorrowedFd<'_>) -> io::Result<Option<u32>> {
            self.calls.push(Call::PidfdPid(pidfd.as_raw_fd()));

            Ok(self.looks.next().expect("a look at the pidfd too many"))
        }

        fn start_time(&mut self, pid: u32) -> io::Result<u64> {
            self.calls.push(Call::StartTime(pid));

            self.read(pid).map(|()| START_TIME)
        }

        fn real_uid(&mut self, pid: u32) -> io::Result<u32> {
            self.calls.push(Call::RealUid(pid));

            self.read(pid).map(|()| UID)
        }
    }

    /// A call that [`Scripted`] got, with the pidfd or the pid that it was for.
    #[derive(Debug, PartialEq)]
    enum Call {
        PidfdPid(RawFd),
        StartTime(u32),
        RealUid(u32),
    }

    /// The pid of the process that [`Scripted`] shows.
    const PID: u32 = 4321;

    /// The start time of the process that [`Scripted`] shows.
    const START_TIME: u64 = 1234;

    /// The uid of the process that [`Scripted`] shows, and of the subjects that tests make of it.
    const UID: u32 = 1000;
}
