//! Tests of the registration of authentication agents: who may register an agent for which
//! subject, unregistering, and forgetting the agents that leave the bus.
//!
//! Registering an agent doesn't call it, so nothing serves the agents of these tests.

use super::{OTHER_UID, Root, Setup, bus_name_subject, own_uid};
use crate::proc;
use futures_util::{Stream, StreamExt};
use std::{
    collections::HashMap,
    pin::{Pin, pin},
    process,
};
use zbus::Variant;
use zbus_polkit::policykit1::{AuthorityProxy, Error, Subject};

#[tokio::test]
async fn an_agent_registers_for_its_session() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());

    let result = register(&proxy, &own_session(), PATH).await;

    assert_eq!(result, Ok(()));
    next(&mut changed).await;
}

#[tokio::test]
async fn an_agent_registers_for_a_process() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());

    let result = register(&proxy, &own_process(), PATH).await;

    assert_eq!(result, Ok(()));
    next(&mut changed).await;
}

#[tokio::test]
async fn fallback_is_an_option() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let options = HashMap::from([("fallback", Variant::from(true))]);

    let result = proxy
        .register_authentication_agent_with_options(&own_process(), LOCALE, PATH, &options)
        .await
        .map_err(Error::from);

    assert_eq!(result, Ok(()));
    // A fallback agent holds its subject's place all the same.
    let second = register(&proxy, &own_process(), OTHER_PATH).await;
    assert_eq!(second, Err(failed(ALREADY_EXISTS)));
}

#[tokio::test]
async fn a_second_agent_for_a_subject_is_refused() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let other = setup.connect().await;
    let other_proxy = setup.proxy_on(&other).await;

    // Whether from the same connection, at another path, or from another connection.
    for subject in [own_process(), own_session()] {
        register(&proxy, &subject, PATH).await.unwrap();

        let again = register(&proxy, &subject, OTHER_PATH).await;
        let from_other = register(&other_proxy, &subject, PATH).await;

        assert_eq!(again, Err(failed(ALREADY_EXISTS)), "{}", subject.kind());
        assert_eq!(
            from_other,
            Err(failed(ALREADY_EXISTS)),
            "{}",
            subject.kind()
        );
    }
}

#[tokio::test]
async fn a_user_may_not_register_for_another_users_session() {
    let setup = Setup::new(Root::Nobody).await;
    // The session is checked before the user, as by polkitd.
    let subject = Subject::new_for_unix_session("c2");

    let result = register(&setup.proxy().await, &subject, PATH).await;

    assert_eq!(result, Err(failed(OTHER_SESSION)));
}

#[tokio::test]
async fn a_user_may_not_register_for_another_users_process() {
    let setup = Setup::new(Root::Nobody).await;

    let result = register(&setup.proxy().await, &own_process_as(OTHER_UID), PATH).await;

    assert_eq!(result, Err(failed(OTHER_USER)));
}

#[tokio::test]
async fn a_user_may_not_claim_another_users_process() {
    // Where the test's user runs pid 1, as root of a rootless container may, the test has no
    // process of another user to pass.
    if proc::real_uid(1).unwrap() == own_uid() {
        return;
    }
    let setup = Setup::new(Root::Nobody).await;
    // Passed with the test's uid, which isn't the one that pid 1 runs as.
    let subject = Subject::new_for_pid(1, None, Some(own_uid().cast_signed())).unwrap();

    let result = register(&setup.proxy().await, &subject, PATH).await;

    assert_eq!(result, Err(failed(OTHER_USER)));
}

#[tokio::test]
async fn root_may_register_for_another_users_process() {
    let setup = Setup::new(Root::Me).await;

    let result = register(&setup.proxy().await, &own_process_as(OTHER_UID), PATH).await;

    assert_eq!(result, Ok(()));
}

#[tokio::test]
async fn an_agent_registers_only_for_its_own_session() {
    // Even root's, for a session that the test isn't in.
    let setup = Setup::new(Root::Me).await;
    let subject = Subject::new_for_unix_session("c2");

    let result = register(&setup.proxy().await, &subject, PATH).await;

    assert_eq!(result, Err(failed(OTHER_SESSION)));
}

#[tokio::test]
async fn a_session_that_does_not_resolve_is_another_one() {
    let setup = Setup::new(Root::Me).await;
    let proxy = setup.proxy().await;

    // One that logind doesn't know, and one that it resolves relative to its own caller, which
    // allowd refuses: neither is the caller's session, which resolves, as polkitd tells.
    for id in ["c9", "self"] {
        let result = register(&proxy, &Subject::new_for_unix_session(id), PATH).await;

        assert_eq!(result, Err(failed(OTHER_SESSION)), "{id}");
    }
}

#[tokio::test]
async fn a_bus_name_cannot_register() {
    // Even root's.
    let setup = Setup::new(Root::Me).await;
    let subject = bus_name_subject(&setup.client);

    let result = register(&setup.proxy().await, &subject, PATH).await;

    assert_eq!(result, Err(failed(NOT_FOR_AGENTS)));
}

#[tokio::test]
async fn an_unknown_kind_cannot_register() {
    let setup = Setup::new(Root::Me).await;
    // The kind of an identity, not of a subject.
    let subject = ("unix-user", HashMap::from([("uid", Variant::from(0u32))]));

    let result = setup
        .proxy()
        .await
        .inner()
        .call_method("RegisterAuthenticationAgent", &(subject, "en_US", PATH))
        .await
        .map(|_| ())
        .map_err(Error::from);

    let message = "Error getting subject: Unknown subject of kind `unix-user'";
    assert_eq!(result, Err(failed(message)));
}

#[tokio::test]
async fn an_invalid_path_is_refused() {
    let setup = Setup::new(Root::Nobody).await;

    let result = register(&setup.proxy().await, &own_process(), INVALID_PATH).await;

    assert_eq!(
        result,
        Err(failed(&format!("Invalid object path '{INVALID_PATH}'")))
    );
}

#[tokio::test]
async fn an_agent_already_there_is_told_of_before_an_invalid_path() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    register(&proxy, &own_process(), PATH).await.unwrap();

    let result = register(&proxy, &own_process(), INVALID_PATH).await;

    assert_eq!(result, Err(failed(ALREADY_EXISTS)));
}

#[tokio::test]
async fn an_agent_unregisters() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());
    register(&proxy, &own_session(), PATH).await.unwrap();
    next(&mut changed).await;

    let result = unregister(&proxy, &own_session(), PATH).await;

    assert_eq!(result, Ok(()));
    next(&mut changed).await;
    // Its subject is free for another agent.
    assert_eq!(register(&proxy, &own_session(), OTHER_PATH).await, Ok(()));
}

#[tokio::test]
async fn unregistering_needs_the_same_path() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    register(&proxy, &own_process(), PATH).await.unwrap();

    // An invalid path is just another path that doesn't match, as for polkitd.
    for path in [OTHER_PATH, INVALID_PATH] {
        let result = unregister(&proxy, &own_process(), path).await;

        assert_eq!(result, Err(failed("Object paths do not match")), "{path}");
    }
    // The agent is still there.
    assert_eq!(unregister(&proxy, &own_process(), PATH).await, Ok(()));
}

#[tokio::test]
async fn unregistering_needs_the_same_connection() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let other = setup.connect().await;
    register(&proxy, &own_process(), PATH).await.unwrap();

    // With another path too: the connection is checked first.
    for path in [PATH, OTHER_PATH] {
        let result = unregister(&setup.proxy_on(&other).await, &own_process(), path).await;

        assert_eq!(
            result,
            Err(failed("System bus names do not match")),
            "{path}"
        );
    }
}

#[tokio::test]
async fn unregistering_an_agent_that_is_not_there_fails() {
    let setup = Setup::new(Root::Nobody).await;

    let result = unregister(&setup.proxy().await, &own_process(), PATH).await;

    assert_eq!(result, Err(failed("No such agent registered")));
}

#[tokio::test]
async fn unregistering_takes_the_checks_of_registering() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let cases = [
        (Subject::new_for_unix_session("c2"), OTHER_SESSION),
        (bus_name_subject(&setup.client), NOT_FOR_AGENTS),
        (own_process_as(OTHER_UID), OTHER_USER),
    ];

    for (subject, message) in &cases {
        let result = unregister(&proxy, subject, PATH).await;

        assert_eq!(result, Err(failed(message)), "{}", subject.kind());
    }
}

#[tokio::test]
async fn an_agent_that_leaves_the_bus_is_forgotten() {
    let setup = Setup::new(Root::Nobody).await;
    let proxy = setup.proxy().await;
    let mut changed = pin!(proxy.receive_changed().await.unwrap());
    let leaving = setup.connect().await;
    register(&proxy, &own_process(), PATH).await.unwrap();
    register(&setup.proxy_on(&leaving).await, &own_session(), PATH)
        .await
        .unwrap();
    // Each registration emits `Changed` before it replies.
    next(&mut changed).await;
    next(&mut changed).await;

    leaving.close().await.unwrap();

    next(&mut changed).await;
    // Its session is free for another agent, but the agent of the connection that stays is still
    // there.
    assert_eq!(register(&proxy, &own_session(), PATH).await, Ok(()));
    assert_eq!(
        register(&proxy, &own_process(), OTHER_PATH).await,
        Err(failed(ALREADY_EXISTS))
    );
}

/// Registers an agent at `path` for `subject`, through `proxy`.
async fn register(
    proxy: &AuthorityProxy<'_>,
    subject: &Subject<'_>,
    path: &str,
) -> Result<(), Error> {
    proxy
        .register_authentication_agent(subject, LOCALE, path)
        .await
        .map_err(Error::from)
}

/// Unregisters the agent at `path` for `subject`, through `proxy`.
async fn unregister(
    proxy: &AuthorityProxy<'_>,
    subject: &Subject<'_>,
    path: &str,
) -> Result<(), Error> {
    proxy
        .unregister_authentication_agent(subject, path)
        .await
        .map_err(Error::from)
}

/// Waits for the next signal of `signals`.
async fn next<S>(signals: &mut Pin<&mut S>)
where
    S: Stream,
{
    signals.next().await.expect("the signals ended");
}

/// A `unix-process` subject for the test's process, with its uid.
fn own_process() -> Subject<'static> {
    Subject::new_for_pid(process::id(), None, None).unwrap()
}

/// A `unix-process` subject for the test's process, passed with `uid`.
fn own_process_as(uid: u32) -> Subject<'static> {
    Subject::new_for_pid(process::id(), None, Some(uid.cast_signed())).unwrap()
}

/// The session that holds the test's process.
fn own_session() -> Subject<'static> {
    Subject::new_for_unix_session("c1")
}

/// A `Failed` error with the given message.
fn failed(message: &str) -> Error {
    Error::Failed(message.into())
}

/// The path of the agents that the tests register, which nothing serves.
const PATH: &str = "/org/freedesktop/PolicyKit1/AuthenticationAgent";

/// Another path, which nothing serves either.
const OTHER_PATH: &str = "/org/example/Agent";

/// A string that isn't an object path.
const INVALID_PATH: &str = "org/example/Agent";

/// The locale that the tests' agents register with.
const LOCALE: &str = "en_US.UTF-8";

/// polkitd's error for a subject that already has an agent.
const ALREADY_EXISTS: &str = "An authentication agent already exists for the given subject";

/// polkitd's error for a session other than the caller's.
const OTHER_SESSION: &str =
    "Passed session and the session the caller is in differs. They must be equal for now.";

/// polkitd's error for a subject of another user than the caller's, or whose uid doesn't match.
const OTHER_USER: &str = "User of caller and user of subject differs.";

/// polkitd's error for a subject of a kind that agents don't register for.
const NOT_FOR_AGENTS: &str =
    "Only unix-process and unix-session subjects can be used for authentication agents.";
