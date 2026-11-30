//! The `org.freedesktop.PolicyKit1.Authority` interface.

use crate::{
    rules::{self, Verdict},
    subject::{self, Resolved},
};
use std::collections::HashMap;
use zbus::{
    Connection, ObjectPath, Str, Variant,
    message::Header,
    names::{BusName, WellKnownName},
    object_server::SignalEmitter,
};
use zbus_polkit::policykit1::{
    ActionDescription, AuthorityFeatures, AuthorizationResult, CheckAuthorizationFlags, Error,
    Identity, ImplicitAuthorization, Subject, TemporaryAuthorization,
};

/// The authority, as polkit's clients see it.
pub struct Authority {
    /// The uid that is trusted as root.
    root: u32,
    /// The name that logind is reached at.
    logind: BusName<'static>,
}

impl Authority {
    /// An authority that trusts `root` as the uid of root, and reaches logind at `logind`: 0 and
    /// [`logind::NAME`](crate::logind::NAME), except in tests.
    pub fn new(root: u32, logind: BusName<'static>) -> Self {
        Self { root, logind }
    }
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    /// The actions that the authority knows of: polkit's own `org.freedesktop.policykit.exec`,
    /// for running a program as another user, which takes an administrator's authentication.
    /// Their descriptions are in English, whatever the locale.
    #[zbus(out_args("action_descriptions"))]
    async fn enumerate_actions(&self, locale: &str) -> Vec<ActionDescription<'static>> {
        let _ = locale;

        let auth_admin = ImplicitAuthorization::AdministratorAuthenticationRequired;
        let exec = ActionDescription {
            action_id: EXEC_ACTION_ID,
            description: EXEC_DESCRIPTION,
            message: EXEC_MESSAGE,
            vendor_name: VENDOR_NAME,
            vendor_url: VENDOR_URL,
            icon_name: Str::default(),
            implicit_any: auth_admin,
            implicit_inactive: auth_admin,
            implicit_active: auth_admin,
            annotations: HashMap::new(),
        };

        // Never empty: libpolkit gives pkexec an empty list as `NULL`, which pkexec takes for a
        // failure, and then crashes on reading the error that it expects with it.
        vec![exec]
    }

    /// Checks whether `subject` is authorized for the action with the ID `action_id`.
    ///
    /// Root may check for any subject, and pass details. Anyone else may only check for a subject
    /// of its own user, and pass none; a process must still run as the uid passed with it. A root
    /// subject is authorized, unless `flags` hold `ALWAYS_CHECK`. Any other subject is a
    /// challenge, as there's no agent to authenticate it through.
    //
    // In a 1-tuple, for zbus to send the result as one argument, a structure, as polkit declares
    // it, and libpolkit reads it: zbus sends a structure on its own as its fields.
    #[zbus(out_args("result"))]
    #[expect(
        clippy::too_many_arguments,
        reason = "polkit's interface fixes five of them, and zbus passes the header and connection"
    )]
    async fn check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        subject: Subject<'_>,
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: CheckAuthorizationFlags,
        cancellation_id: &str,
    ) -> Result<(AuthorizationResult<'static>,), Error> {
        // Any action is checked alike, as the rules know of none.
        let _ = action_id;
        // Checks can't be cancelled, so the ID to cancel this one by goes unused.
        let _ = cancellation_id;

        let caller = subject::caller(connection, &header).await?;
        let subject = subject::resolve(connection, &self.logind, &subject).await?;
        let has_details = !details.is_empty();
        if !may_check(caller.uid, &subject, has_details, self.root) {
            return Err(not_authorized(has_details));
        }

        let result = match rules::verdict(subject.uid, self.root, flags) {
            Verdict::Authorized => AuthorizationResult {
                is_authorized: true,
                is_challenge: false,
                details: HashMap::new(),
            },
            // Authenticating would take an agent, and there's none.
            Verdict::AdministratorAuthentication => AuthorizationResult {
                is_authorized: false,
                is_challenge: true,
                details: result_details(&details),
            },
        };

        Ok((result,))
    }

    /// Cancels the caller's check with `cancellation_id`: fails, as each check ends before its
    /// call returns, and so has none to be cancelled by.
    async fn cancel_check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        cancellation_id: &str,
    ) -> Result<(), Error> {
        let sender = header.sender().map(|sender| sender.as_str());

        Err(Error::Failed(
            format!(
                "No such cancellation_id `{cancellation_id}' for name {}",
                sender.unwrap_or_default()
            )
            .into(),
        ))
    }

    /// The temporary authorizations that apply to the subject: none are kept.
    #[zbus(out_args("temporary_authorizations"))]
    async fn enumerate_temporary_authorizations(
        &self,
        subject: Subject<'_>,
    ) -> Vec<TemporaryAuthorization<'static>> {
        let _ = subject;

        Vec::new()
    }

    /// Revokes the temporary authorizations of the subject: none are kept.
    async fn revoke_temporary_authorizations(&self, subject: Subject<'_>) {
        let _ = subject;
    }

    /// Revokes the temporary authorization of the ID: none are kept.
    async fn revoke_temporary_authorization_by_id(&self, id: &str) {
        let _ = id;
    }

    /// Registers the caller's authentication agent, at `object_path`, for `subject`: any
    /// registration is accepted, and no agent is ever asked to authenticate anyone.
    async fn register_authentication_agent(
        &self,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
    ) {
        let _ = (subject, locale, object_path);
    }

    /// Same as `RegisterAuthenticationAgent`, with `options`.
    async fn register_authentication_agent_with_options(
        &self,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
        options: HashMap<&str, Variant<'_>>,
    ) {
        let _ = (subject, locale, object_path, options);
    }

    /// Unregisters the caller's authentication agent at `object_path` for `subject`: any
    /// unregistration is accepted, as any registration is.
    async fn unregister_authentication_agent(&self, subject: Subject<'_>, object_path: &str) {
        let _ = (subject, object_path);
    }

    /// Takes the word of polkit's helper that the user of an authentication agent authenticated
    /// as `identity` for the authentication with `cookie`: fails, as no agent is asked to
    /// authenticate anyone, so no cookie is known.
    async fn authentication_agent_response(
        &self,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        let _ = (cookie, identity);

        Err(no_session_for_cookie())
    }

    /// Same as `AuthenticationAgentResponse`, for an authentication through an agent of the user
    /// with `uid`.
    async fn authentication_agent_response2(
        &self,
        uid: u32,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        let _ = (uid, cookie, identity);

        Err(no_session_for_cookie())
    }

    /// Same as `AuthenticationAgentResponse2`, with the agent's process as `subject`.
    async fn authentication_agent_response3(
        &self,
        cookie: &str,
        identity: Identity<'_>,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        let _ = (cookie, identity, subject);

        Err(no_session_for_cookie())
    }

    #[zbus(property)]
    fn backend_name(&self) -> &str {
        "allowd"
    }

    #[zbus(property)]
    fn backend_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    #[zbus(property)]
    fn backend_features(&self) -> AuthorityFeatures {
        AuthorityFeatures::empty()
    }

    /// Emitted when the actions or the authorizations change.
    #[zbus(signal)]
    pub async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// The object path that the authority is served at.
pub const PATH: ObjectPath<'static> =
    ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/Authority");

/// The well-known name that the authority owns on the system bus.
pub const NAME: WellKnownName<'static> =
    WellKnownName::from_static_str_unchecked("org.freedesktop.PolicyKit1");

/// Whether a caller with the given uid may check for `subject`, passing details if `has_details`.
///
/// Root may check for any subject, and pass details. Anyone else may only check for a subject of
/// its own user whose uid matches, as a process's uid is the caller's word, and pass no details,
/// which could spoof the authentication dialog.
fn may_check(caller_uid: u32, subject: &Resolved, has_details: bool, root: u32) -> bool {
    caller_uid == root || (subject.uid == caller_uid && subject.uid_matches && !has_details)
}

/// polkitd's error for a caller that may not check for a subject, passing details if
/// `has_details`.
fn not_authorized(has_details: bool) -> Error {
    let message = if has_details {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() and \
         pass details"
    } else {
        "Only trusted callers (e.g. uid 0 or an action owner) can use CheckAuthorization() for \
         subjects belonging to other identities"
    };

    Error::NotAuthorized(message.into())
}

/// The details of the result of a check with `details`, for a subject that has to authenticate as
/// an administrator, as polkitd tells them: the check's, and what the rules come to, as
/// `polkit.result`.
fn result_details(details: &HashMap<&str, &str>) -> HashMap<Str<'static>, Str<'static>> {
    let mut result: HashMap<_, _> = details
        .iter()
        .map(|(&key, &value)| (Str::from(key.to_owned()), Str::from(value.to_owned())))
        .collect();
    result.insert("polkit.result".into(), "auth_admin".into());

    result
}

/// polkitd's error for a response for an authentication with a cookie that it doesn't know.
fn no_session_for_cookie() -> Error {
    Error::Failed("No session for cookie".into())
}

/// The ID of pkexec's action, for running a program as another user.
const EXEC_ACTION_ID: Str<'static> = Str::from_static("org.freedesktop.policykit.exec");

/// The description of pkexec's action.
const EXEC_DESCRIPTION: Str<'static> = Str::from_static("Run a program as another user");

/// The message that authentication agents show for pkexec's action.
const EXEC_MESSAGE: Str<'static> =
    Str::from_static("Authentication is required to run a program as another user");

/// The vendor of pkexec's action, polkit.
const VENDOR_NAME: Str<'static> = Str::from_static("The polkit project");

/// The URL of the vendor of pkexec's action.
const VENDOR_URL: Str<'static> =
    Str::from_static("http://www.freedesktop.org/wiki/Software/polkit/");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{Root, Setup, own_uid};
    use std::process;
    use zbus::Message;

    #[tokio::test]
    async fn a_check_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone());
        // The bus sets the sender of each call that it passes on, so this one bypasses it.
        let call = Message::method_call(PATH, "CheckAuthorization")
            .build(&())
            .unwrap();
        // Root's process, which a caller taken for root would be authorized for.
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();

        let result = authority
            .check_authorization(
                call.header(),
                &setup.client,
                subject,
                "org.freedesktop.policykit.exec",
                HashMap::new(),
                CheckAuthorizationFlags::empty(),
                "",
            )
            .await;

        assert_eq!(result, Err(Error::Failed("The call has no sender".into())));
    }

    #[test]
    fn root_may_check_for_anyone() {
        // For another user's subject, which doesn't match, with details.
        assert!(may_check(ROOT, &subject(UID, false), true, ROOT));
    }

    #[test]
    fn a_user_may_check_for_itself() {
        assert!(may_check(UID, &subject(UID, true), false, ROOT));
    }

    #[test]
    fn a_user_may_not_check_with_details() {
        assert!(!may_check(UID, &subject(UID, true), true, ROOT));
    }

    #[test]
    fn a_user_may_not_check_for_a_subject_that_does_not_match() {
        assert!(!may_check(UID, &subject(UID, false), false, ROOT));
    }

    #[test]
    fn a_user_may_not_check_for_another_user() {
        // Root, whom a mix-up of the caller with the subject would let anyone check for.
        assert!(!may_check(UID, &subject(ROOT, true), false, ROOT));
    }

    /// A subject of the user with the given uid, which matches if `uid_matches`.
    fn subject(uid: u32, uid_matches: bool) -> Resolved {
        Resolved {
            uid,
            uid_matches,
            process: None,
            session: None,
        }
    }

    /// The uid trusted as root.
    const ROOT: u32 = 0;

    /// The uid of a user other than root.
    const UID: u32 = 1000;
}
