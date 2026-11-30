//! A minimal client of logind, systemd's login manager.

use zbus::{
    Connection, ObjectPath, OwnedObjectPath,
    names::{BusName, ErrorName, WellKnownName},
    proxy::CacheProperties,
};

/// The well-known name that logind owns on the system bus.
pub const NAME: BusName<'static> = BusName::WellKnown(WellKnownName::from_static_str_unchecked(
    "org.freedesktop.login1",
));

/// The session with the ID.
///
/// `logind` is the name that the call goes to: [`NAME`], except in tests.
pub async fn session(
    connection: &Connection,
    logind: &BusName<'_>,
    id: &str,
) -> zbus::Result<OwnedObjectPath> {
    ManagerProxy::builder(connection)
        .destination(logind)
        .cache_properties(CacheProperties::No)
        .build()
        .await?
        .get_session(id)
        .await
}

/// The uid of the user of the session.
pub async fn session_uid(
    connection: &Connection,
    logind: &BusName<'_>,
    session: &ObjectPath<'_>,
) -> zbus::Result<u32> {
    let (uid, _) = SessionProxy::builder(connection)
        .destination(logind)
        .cache_properties(CacheProperties::No)
        .path(session)
        .build()
        .await?
        .user()
        .await?;

    Ok(uid)
}

/// The session of the process with the given pid.
///
/// That's the session that the process is in or, if it's in none, the display session of the user
/// whose processes logind counts it among, by the session or user manager that it runs under,
/// whatever its uid. `None` if there's no such user, or the user has no display session.
///
/// The pid is that of whichever process has it during the call. pid 0, which logind takes for its
/// caller's, is in no session.
pub async fn session_of_process(
    connection: &Connection,
    logind: &BusName<'_>,
    pid: u32,
) -> zbus::Result<Option<OwnedObjectPath>> {
    if pid == 0 {
        return Ok(None);
    }
    let manager = ManagerProxy::builder(connection)
        .destination(logind)
        .cache_properties(CacheProperties::No)
        .build()
        .await?;
    match manager.get_session_by_pid(pid).await {
        Ok(session) => return Ok(Some(session)),
        Err(zbus::Error::MethodError(name, ..)) if name == NO_SESSION_FOR_PID => (),
        Err(e) => return Err(e),
    }

    let user = match manager.get_user_by_pid(pid).await {
        Ok(user) => user,
        Err(zbus::Error::MethodError(name, ..)) if name == NO_USER_FOR_PID => return Ok(None),
        Err(e) => return Err(e),
    };
    let (_, display) = UserProxy::builder(connection)
        .destination(logind)
        .cache_properties(CacheProperties::No)
        .path(user)
        .build()
        .await?
        .display()
        .await?;

    Ok((display.as_str() != "/").then_some(display))
}

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_path = "/org/freedesktop/login1"
)]
trait Manager {
    fn get_session(&self, id: &str) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "GetSessionByPID")]
    fn get_session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(name = "GetUserByPID")]
    fn get_user_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(interface = "org.freedesktop.login1.Session")]
trait Session {
    #[zbus(property(emits_changed_signal = "const"))]
    fn user(&self) -> zbus::Result<(u32, OwnedObjectPath)>;
}

#[zbus::proxy(interface = "org.freedesktop.login1.User")]
trait User {
    #[zbus(property)]
    fn display(&self) -> zbus::Result<(String, OwnedObjectPath)>;
}

/// The error that logind replies with to `GetSessionByPID`, for a process in no session.
const NO_SESSION_FOR_PID: ErrorName<'static> =
    ErrorName::from_static_str_unchecked("org.freedesktop.login1.NoSessionForPID");

/// The error that logind replies with to `GetUserByPID`, for a process under no session or user
/// manager.
const NO_USER_FOR_PID: ErrorName<'static> =
    ErrorName::from_static_str_unchecked("org.freedesktop.login1.NoUserForPID");

#[cfg(test)]
mod tests {
    use super::{session, session_of_process, session_uid};
    use crate::tests::{
        OTHER_UID, PID_IN_C2, PID_OF_OTHER_USER, PID_OF_OWN_USER, Root, Setup, own_uid,
    };
    use std::process;
    use zbus::ObjectPath;

    #[tokio::test]
    async fn a_session_is_found_by_id() {
        let setup = Setup::new(Root::Me).await;

        let found = session(&setup.client, &setup.logind, "c1").await.unwrap();

        assert_eq!(found.as_str(), C1);
    }

    #[tokio::test]
    async fn a_session_knows_its_user() {
        let setup = Setup::new(Root::Me).await;
        let c2 = session(&setup.client, &setup.logind, "c2").await.unwrap();

        let uid = session_uid(&setup.client, &setup.logind, &c2)
            .await
            .unwrap();

        assert_eq!(uid, OTHER_UID);
        let c1 = ObjectPath::try_from(C1).unwrap();
        let uid = session_uid(&setup.client, &setup.logind, &c1)
            .await
            .unwrap();
        assert_eq!(uid, own_uid());
    }

    #[tokio::test]
    async fn a_process_is_in_its_session() {
        let setup = Setup::new(Root::Me).await;

        let found = session_of_process(&setup.client, &setup.logind, process::id())
            .await
            .unwrap();
        assert_eq!(found.unwrap().as_str(), C1);
        // Not its user's display session, which the test's process is in too.
        let found = session_of_process(&setup.client, &setup.logind, PID_IN_C2)
            .await
            .unwrap();
        assert_eq!(found.unwrap().as_str(), C2);
    }

    #[tokio::test]
    async fn a_process_outside_sessions_is_in_its_users_display_session() {
        let setup = Setup::new(Root::Me).await;

        let found = session_of_process(&setup.client, &setup.logind, PID_OF_OWN_USER)
            .await
            .unwrap();

        assert_eq!(found.unwrap().as_str(), C1);
    }

    #[tokio::test]
    async fn a_user_without_display_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = session_of_process(&setup.client, &setup.logind, PID_OF_OTHER_USER)
            .await
            .unwrap();

        assert!(found.is_none());
    }

    #[tokio::test]
    async fn a_process_of_no_user_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = session_of_process(&setup.client, &setup.logind, u32::MAX)
            .await
            .unwrap();

        assert!(found.is_none());
    }

    #[tokio::test]
    async fn pid_0_has_no_session() {
        let setup = Setup::new(Root::Me).await;

        let found = session_of_process(&setup.client, &setup.logind, 0)
            .await
            .unwrap();

        assert!(found.is_none());
    }

    const C1: &str = "/org/freedesktop/login1/session/c1";
    const C2: &str = "/org/freedesktop/login1/session/c2";
}
