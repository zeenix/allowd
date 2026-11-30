//! Tests of `CheckAuthorization` without user interaction: who may check for whom, and what the
//! subjects get.

use super::{OTHER_UID, Root, Setup, own_uid};
use crate::proc;
use std::{collections::HashMap, process};
use zbus_polkit::policykit1::{AuthorizationResult, CheckAuthorizationFlags, Error, Subject};

#[tokio::test]
async fn root_is_authorized() {
    let setup = Setup::new(Root::Me).await;
    let subject = own_process();

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Ok(authorized()));
}

#[tokio::test]
async fn roots_result_has_no_details() {
    let setup = Setup::new(Root::Me).await;

    let result = check(
        &setup,
        &own_process(),
        DETAILS,
        CheckAuthorizationFlags::empty(),
    )
    .await;

    assert_eq!(result, Ok(authorized()));
}

#[tokio::test]
async fn a_challenge_has_the_checks_details_and_the_rules_result() {
    let setup = Setup::new(Root::Me).await;
    let subject = Subject::new_for_unix_session("c2");

    let result = check(&setup, &subject, DETAILS, CheckAuthorizationFlags::empty()).await;

    // As from polkitd, whose `polkit.result` replaces the check's.
    let details = HashMap::from([
        ("polkit.result".into(), "auth_admin".into()),
        ("program".into(), "id".into()),
    ]);
    let challenge = AuthorizationResult {
        details,
        ..challenge()
    };
    assert_eq!(result, Ok(challenge));
}

#[tokio::test]
async fn the_result_is_one_argument() {
    let setup = Setup::new(Root::Me).await;
    let details = HashMap::<&str, &str>::new();
    let args = (
        own_process(),
        ACTION_ID,
        details,
        CheckAuthorizationFlags::empty(),
        "",
    );

    let reply = setup
        .proxy()
        .await
        .inner()
        .call_method("CheckAuthorization", &args)
        .await
        .unwrap();

    // As polkit declares it, and libpolkit reads it: a structure, not its three fields.
    let body = reply.body();
    let body: zbus::Structure<'_> = body.deserialize().unwrap();
    assert!(
        matches!(body.fields(), [zbus::Variant::Structure(_)]),
        "not sent as one structure: {body:?}",
    );
}

#[tokio::test]
async fn root_is_checked_when_asked_to() {
    let setup = Setup::new(Root::Me).await;
    let flags = CheckAuthorizationFlags::ALWAYS_CHECK;

    let result = check(&setup, &own_process(), &[], flags).await;

    assert_eq!(result, Ok(challenge()));
}

#[tokio::test]
async fn the_passed_uid_is_the_subjects_user() {
    let setup = Setup::new(Root::Me).await;
    // The test's process, which runs as the uid trusted as root, passed with another uid.
    let subject = Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap();

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Ok(challenge()));
}

#[tokio::test]
async fn others_are_challenged() {
    let setup = Setup::new(Root::Me).await;
    let subject = Subject::new_for_unix_session("c2");

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Ok(challenge()));
}

#[tokio::test]
async fn others_are_challenged_even_with_interaction_when_no_agent_is_there() {
    let setup = Setup::new(Root::Me).await;
    let subject = Subject::new_for_unix_session("c2");
    let flags = CheckAuthorizationFlags::ALLOW_USER_INTERACTION;

    let result = check(&setup, &subject, &[], flags).await;

    assert_eq!(result, Ok(challenge()));
}

#[tokio::test]
async fn a_user_may_check_itself() {
    let setup = Setup::new(Root::Nobody).await;
    let subject = own_process();

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Ok(challenge()));
}

#[tokio::test]
async fn a_user_may_not_pass_details() {
    let setup = Setup::new(Root::Nobody).await;
    let flags = CheckAuthorizationFlags::empty();

    // Whether for itself or for another user: with details, the error is the same.
    for subject in [own_process(), Subject::new_for_unix_session("c2")] {
        let result = check(&setup, &subject, &[("a", "b")], flags).await;

        assert_eq!(result, Err(refused_with_details()), "{}", subject.kind());
    }
}

#[tokio::test]
async fn a_user_may_not_check_others() {
    let setup = Setup::new(Root::Nobody).await;
    let subject = Subject::new_for_unix_session("c2");

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Err(refused_for_others()));
}

#[tokio::test]
async fn a_user_may_not_check_for_root() {
    let setup = Setup::new(Root::Other).await;
    let flags = CheckAuthorizationFlags::empty();
    // The test's process, passed with root's uid, which doesn't match, and root's session, which
    // does: no subject of root's is authorized before the caller is checked.
    let subjects = [
        Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap(),
        Subject::new_for_unix_session("c2"),
    ];

    for subject in &subjects {
        let without_details = check(&setup, subject, &[], flags).await;
        let with_details = check(&setup, subject, &[("a", "b")], flags).await;

        assert_eq!(
            without_details,
            Err(refused_for_others()),
            "{}",
            subject.kind()
        );
        assert_eq!(
            with_details,
            Err(refused_with_details()),
            "{}",
            subject.kind()
        );
    }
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

    let result = check(&setup, &subject, &[], CheckAuthorizationFlags::empty()).await;

    assert_eq!(result, Err(refused_for_others()));
}

#[tokio::test]
async fn subjects_that_do_not_resolve_fail() {
    // With a start time and a uid, the subject is made without a look at `/proc`.
    let gone = Subject::new_for_pid(u32::MAX, Some(1), Some(own_uid().cast_signed())).unwrap();
    let unknown = Subject::new_for_unix_session("c9");

    // Whether the caller is root or not, as the subject is resolved before the caller is checked.
    for root in [Root::Me, Root::Nobody] {
        let setup = Setup::new(root).await;
        let flags = CheckAuthorizationFlags::empty();

        let gone_result = check(&setup, &gone, &[], flags).await;
        let unknown_result = check(&setup, &unknown, &[], flags).await;

        let message = format!("Process with PID {} not found", u32::MAX);
        assert_eq!(gone_result, Err(Error::Failed(message.into())), "{root:?}");
        let Err(Error::Failed(message)) = unknown_result else {
            panic!("{root:?}: expected a failure, got {unknown_result:?}");
        };
        assert!(
            message.starts_with("Error getting uid for session"),
            "{root:?}: {message}"
        );
    }
}

/// Checks whether `subject` is authorized for [`ACTION_ID`], with `details` and `flags`, from the
/// setup's client, and without a cancellation ID.
async fn check(
    setup: &Setup,
    subject: &Subject<'_>,
    details: &[(&str, &str)],
    flags: CheckAuthorizationFlags,
) -> Result<AuthorizationResult<'static>, Error> {
    let details = HashMap::from_iter(details.iter().copied());

    setup
        .proxy()
        .await
        .check_authorization(subject, ACTION_ID, &details, flags, "")
        .await
        .map_err(Error::from)
}

/// A `unix-process` subject for the test's process, with its uid.
fn own_process() -> Subject<'static> {
    Subject::new_for_pid(process::id(), None, None).unwrap()
}

/// The result for a subject that is authorized.
fn authorized() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: true,
        is_challenge: false,
        details: HashMap::new(),
    }
}

/// The result for a subject that could be authorized through authentication.
fn challenge() -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: false,
        is_challenge: true,
        details: HashMap::from([("polkit.result".into(), "auth_admin".into())]),
    }
}

/// polkitd's error for a caller that may not check for a subject of another user.
fn refused_for_others() -> Error {
    let message = "Only trusted callers (e.g. uid 0 or an action owner) can use \
                   CheckAuthorization() for subjects belonging to other identities";

    Error::NotAuthorized(message.into())
}

/// polkitd's error for a caller that may not pass details.
fn refused_with_details() -> Error {
    let message = "Only trusted callers (e.g. uid 0 or an action owner) can use \
                   CheckAuthorization() and pass details";

    Error::NotAuthorized(message.into())
}

/// The action that the tests check for: pkexec's.
const ACTION_ID: &str = "org.freedesktop.policykit.exec";

/// Details that root passes, one of which a result for a challenge has a value of its own for.
const DETAILS: &[(&str, &str)] = &[("polkit.result", "yes"), ("program", "id")];
