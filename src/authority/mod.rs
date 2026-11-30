//! The `org.freedesktop.PolicyKit1.Authority` interface.

mod agents;
mod authentication;
mod cancellations;

use crate::{
    logind,
    rules::{self, Verdict},
    subject::{self, Caller, Resolved},
};
use agents::{Agents, Registration, Scope, Unregistered};
use cancellations::Cancellations;
use futures_util::StreamExt;
use std::{collections::HashMap, path::PathBuf, pin::pin};
use zbus::{
    Connection, ObjectPath, OwnedObjectPath, Str, Variant,
    fdo::{DBusProxy, NameOwnerChanged, NameOwnerChangedStream},
    message::Header,
    names::{BusName, UniqueName, WellKnownName},
    object_server::{InterfaceRef, SignalEmitter},
};
use zbus_polkit::policykit1::{
    ActionDescription, AuthenticationAgentProxy, AuthorityFeatures, AuthorizationResult,
    CheckAuthorizationFlags, Error, Identity, ImplicitAuthorization, Subject,
    TemporaryAuthorization,
};

/// The authority, as polkit's clients see it.
///
/// Nothing may lock it for writing, with a method or property setter that takes `&mut self`, or
/// with [`InterfaceRef::get_mut`]. Each method call holds a read lock until it returns, which a
/// call that waits for an agent does late. A writer would wait for that call, and the readers
/// after the writer for the writer, [`forget_departed`] among them. Its connection would then
/// stop reading, once it holds as many departures as it queues, and the call would never get
/// what it waits for.
pub struct Authority {
    /// The uid that is trusted as root.
    root: u32,
    /// The name that logind is reached at.
    logind: BusName<'static>,
    /// The socket that userdb is reached at.
    userdb: PathBuf,
    /// The registered authentication agents, and their authentications in progress.
    agents: Agents,
    /// The checks in progress that can be cancelled.
    cancellations: Cancellations,
}

impl Authority {
    /// An authority that trusts `root` as the uid of root, reaches logind at `logind`, and userdb
    /// at `userdb`: 0, [`logind::NAME`] and [`userdb::SOCKET`](crate::userdb::SOCKET), except in
    /// tests.
    pub fn new(root: u32, logind: BusName<'static>, userdb: PathBuf) -> Self {
        Self {
            root,
            logind,
            userdb,
            agents: Agents::default(),
            cancellations: Cancellations::default(),
        }
    }

    /// Forgets the authentication agents of the connection with the unique name `name`, which has
    /// left the bus, and tells whether it had any.
    pub fn forget(&self, name: &UniqueName<'_>) -> bool {
        self.agents.forget(name)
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
    /// of its own user, and pass none; a process must still run as the uid passed with it. Any
    /// action ID that polkit could have is taken, whether the authority lists it or not, and none
    /// other.
    ///
    /// A root subject is authorized, unless `flags` hold `ALWAYS_CHECK`. Any other subject has to
    /// authenticate as an administrator, through the agent of its process or session, if `flags`
    /// allow user interaction and there's such an agent. It's a challenge otherwise.
    ///
    /// A check with a `cancellation_id` other than the empty one can be cancelled by it, with
    /// `CancelCheckAuthorization`, until it ends. Until then, no other check of the caller's can
    /// have it.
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
        // First, so that the check can be cancelled while its caller and subject are looked up
        // too. An empty ID is none.
        let tracked = match cancellation_id {
            "" => None,
            id => Some(self.cancellations.begin(subject::sender(&header)?, id)?),
        };
        // The authentication that an agent is asked for, while the agent is at it.
        let mut asked = None;
        let check = async {
            let caller = subject::caller(connection, &header).await?;
            let subject = subject::resolve(connection, &self.logind, &subject).await?;
            let has_details = !details.is_empty();
            if !may_check(caller.uid, &subject, has_details, self.root) {
                return Err(not_authorized(has_details));
            }
            // As polkitd fails for an action that it doesn't know, at this point. One that polkit
            // couldn't have would be text for the agent's dialog, from any caller.
            if !is_action_id(action_id) {
                return Err(Error::Failed(
                    format!("Action {action_id} is not registered").into(),
                ));
            }

            match rules::verdict(subject.uid, self.root, flags) {
                Verdict::Authorized => Ok(AuthorizationResult {
                    is_authorized: true,
                    is_challenge: false,
                    details: HashMap::new(),
                }),
                Verdict::AdministratorAuthentication => {
                    // Authenticating takes the user's interaction, and an agent to ask the user.
                    let interaction =
                        flags.contains(CheckAuthorizationFlags::ALLOW_USER_INTERACTION);
                    let agent = if interaction {
                        self.agent_for(connection, &subject).await?
                    } else {
                        None
                    };
                    let Some(agent) = agent else {
                        return Ok(challenge(&details));
                    };

                    self.authenticate(agent, &caller, &subject, action_id, &details, &mut asked)
                        .await
                }
            }
        };
        let Some(tracked) = tracked else {
            return check.await.map(|result| (result,));
        };
        if let Some(result) = tracked.run(check).await {
            return result.map(|result| (result,));
        }
        // Cancelled. An agent that the check was waiting for is told to cancel, whether that
        // reaches it or not: the authentication ended with the check, so nothing that the agent
        // does changes what the check comes to.
        if let Some(asked) = asked {
            let _ = asked.cancel().await;
        }

        Err(Error::Cancelled(
            "The authorization check was cancelled".into(),
        ))
    }

    /// Cancels the caller's check with `cancellation_id`, which then fails, whatever it has come
    /// to, and has its agent, if it asked one, cancel the authentication. Fails if the caller has
    /// no check under way with that ID.
    async fn cancel_check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        cancellation_id: &str,
    ) -> Result<(), Error> {
        self.cancellations
            .cancel(subject::sender(&header)?, cancellation_id)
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

    /// Registers the caller's authentication agent, at `object_path`, for `subject`.
    ///
    /// The subject must be a process, or the caller's session (see `callers_session`). Root may
    /// register for a subject of any user; anyone else only for one of its own user, and a process
    /// must still run as the uid passed with it. A subject can have one agent.
    async fn register_authentication_agent(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
    ) -> Result<(), Error> {
        // The messages to agents are in English alone.
        let _ = locale;

        self.register_agent(&header, &emitter, &subject, object_path, false)
            .await
    }

    /// Same as `RegisterAuthenticationAgent`, with `options`: a `fallback` that is `true` has the
    /// agent authenticate only where no other agent is registered.
    async fn register_authentication_agent_with_options(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        subject: Subject<'_>,
        locale: &str,
        object_path: &str,
        options: HashMap<&str, Variant<'_>>,
    ) -> Result<(), Error> {
        // The messages to agents are in English alone.
        let _ = locale;

        self.register_agent(&header, &emitter, &subject, object_path, fallback(&options))
            .await
    }

    /// Unregisters the caller's authentication agent at `object_path` for `subject`, which the
    /// caller must be allowed to register an agent for, and has it cancel its authentications.
    ///
    /// The agent is unregistered once the checks pass, even if `Changed` can't be emitted then.
    async fn unregister_authentication_agent(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        subject: Subject<'_>,
        object_path: &str,
    ) -> Result<(), Error> {
        let connection = emitter.connection();
        let caller = subject::caller(connection, &header).await?;
        let (scope, _) = self.agent_scope(connection, &caller, &subject).await?;
        let Unregistered { proxy, cookies } =
            self.agents.unregister(&scope, &caller.name, object_path)?;
        for cookie in &cookies {
            // The agent is unregistered whether the cancellation reaches it or not, as in polkitd:
            // its authentications end as it answers them, or leaves the bus.
            let _ = authentication::cancel(&proxy, cookie).await;
        }
        // The registry has changed whether the signal goes out or not, so failing the call would
        // tell the caller otherwise.
        let _ = Self::changed(&emitter).await;

        Ok(())
    }

    /// Takes the word of polkit's helper, which only root may give, that the user of an
    /// authentication agent authenticated as `identity` for the authentication with `cookie`.
    ///
    /// It doesn't tell the uid of the agent's user, unlike its successors, so it's taken for an
    /// authentication through an agent of any user.
    async fn authentication_agent_response(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        self.ensure_root(connection, &header).await?;

        self.agents.respond(cookie, None, &identity)
    }

    /// Same as `AuthenticationAgentResponse`, for an authentication through an agent of the user
    /// with `uid`.
    async fn authentication_agent_response2(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        uid: u32,
        cookie: &str,
        identity: Identity<'_>,
    ) -> Result<(), Error> {
        self.ensure_root(connection, &header).await?;

        self.agents.respond(cookie, Some(uid), &identity)
    }

    /// Same as `AuthenticationAgentResponse2`, with the agent's process as `subject`: a
    /// `unix-process`, by its pidfd or by its pid and start time, passed with the uid of the
    /// agent's user.
    async fn authentication_agent_response3(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
        cookie: &str,
        identity: Identity<'_>,
        subject: Subject<'_>,
    ) -> Result<(), Error> {
        self.ensure_root(connection, &header).await?;
        if subject.kind() != "unix-process" {
            // polkitd's error, as it reads a subject of another kind as a process without a
            // pidfd or a pid.
            return Err(Error::Failed(
                "Subject's PIDFD '-1' for PID '0' is no longer valid.".into(),
            ));
        }
        // A process that has gone, or been replaced, fails. The uid is the one that root passed,
        // whatever the process's is now.
        let agent = subject::resolve(connection, &self.logind, &subject).await?;

        self.agents.respond(cookie, Some(agent.uid), &identity)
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

    /// Emitted when the actions or the authorizations change, and when an authentication agent
    /// registers, unregisters or leaves the bus.
    #[zbus(signal)]
    pub async fn changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// The object path that the authority is served at.
pub const PATH: ObjectPath<'static> =
    ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/Authority");

/// The well-known name that the authority owns on the system bus.
pub const NAME: WellKnownName<'static> =
    WellKnownName::from_static_str_unchecked("org.freedesktop.PolicyKit1");

/// Forgets the authentication agents of the connections that leave the bus, as `departures`
/// tells, emitting `Changed` from `authority` for each connection that had any.
///
/// `departures` is best matched on an empty new owner
/// (`receive_name_owner_changed_with_args(&[(2, "")])`), so that the bus only sends the names
/// that leave.
///
/// Runs until `departures` ends, as when its connection closes, until a signal in it doesn't
/// decode, or until emitting `Changed` fails, which only a broken connection makes it do. It's to
/// run from the moment that the departures are asked for: until they're taken, the connection holds
/// only so many of them, and then stops reading. For the same reason, it reads `authority` through
/// [`InterfaceRef::get`], for which no writer may be waiting (see [`Authority`]).
pub async fn forget_departed(
    departures: NameOwnerChangedStream,
    authority: &InterfaceRef<Authority>,
) -> zbus::Result<()> {
    let mut departures = pin!(departures);

    while let Some(signal) = departures.next().await {
        let Some(name) = departed(&signal)? else {
            continue;
        };
        let forgot = authority.get().await.forget(&name);
        if forgot {
            Authority::changed(authority.signal_emitter()).await?;
        }
    }

    Ok(())
}

/// The unique name of the connection that left the bus, if `signal`, of a name that left, tells
/// of one.
///
/// A unique name leaves with its connection, while a well-known name only leaves its owner, which
/// may stay.
fn departed(signal: &NameOwnerChanged) -> zbus::Result<Option<UniqueName<'_>>> {
    let args = signal.args()?;
    let (BusName::Unique(name), None) = (args.name, args.new_owner.as_ref()) else {
        return Ok(None);
    };

    Ok(Some(name))
}

impl Authority {
    /// Registers the authentication agent of the caller of the call with `header`, at
    /// `object_path`, for `subject`, and emits `Changed` through `emitter`.
    ///
    /// The agent stays registered, and the call succeeds, even if `Changed` can't be emitted, as
    /// for an unregistration.
    ///
    /// `fallback` is whether the agent is only to authenticate where no other agent is
    /// registered. The checks are polkitd's, in its order.
    async fn register_agent(
        &self,
        header: &Header<'_>,
        emitter: &SignalEmitter<'_>,
        subject: &Subject<'_>,
        object_path: &str,
        fallback: bool,
    ) -> Result<(), Error> {
        let connection = emitter.connection();
        let caller = subject::caller(connection, header).await?;
        let (scope, uid) = self.agent_scope(connection, &caller, subject).await?;
        let Ok(path) = ObjectPath::try_from(object_path) else {
            // polkitd tells of an agent already registered for the subject first.
            self.agents.ensure_vacant(&scope)?;

            return Err(Error::Failed(
                format!("Invalid object path '{object_path}'").into(),
            ));
        };
        let path = path.into_owned();
        // Built before the registration, which checks for another agent and inserts this one
        // under one lock, with no `.await` in between.
        let proxy = AuthenticationAgentProxy::builder(connection)
            .destination(caller.name.clone())
            .path(path.clone())
            .build()
            .await?;
        // The agent is inserted first, and only then is the bus asked whether the caller is still
        // on it. Asked before, the bus could tell that it is, and then of a departure that
        // `forget_departed` handles before the insertion, which would then stay.
        let registration = self.agents.register(
            scope,
            caller.name.clone(),
            path.into(),
            uid,
            fallback,
            proxy,
        )?;
        self.withdraw_if_gone(connection, registration, &caller.name)
            .await?;
        // The registry has changed whether the signal goes out or not, as for an unregistration.
        let _ = Self::changed(emitter).await;

        Ok(())
    }

    /// The scope of the authentication agent that `caller` registers or unregisters for
    /// `subject` (a process, or the caller's session, see `callers_session`), and the uid of the
    /// subject's user, which the agent is for.
    ///
    /// Root may register for a subject of any user; anyone else only for one of its own user
    /// whose uid matches. The agent is for the subject's user, as in polkitd, rather than for the
    /// caller's: pkexec registers its own agent as root, for the process of the user that runs
    /// it.
    async fn agent_scope(
        &self,
        connection: &Connection,
        caller: &Caller,
        subject: &Subject<'_>,
    ) -> Result<(Scope, u32), Error> {
        let (resolved, scope) = match subject.kind() {
            "unix-session" => {
                // Root's agent too is for its own session alone.
                let own = self.callers_session(connection, caller).await?;
                // The caller's own session resolves, so one that doesn't, such as one that logind
                // doesn't know, is another session too, as polkitd tells it.
                let resolved = subject::resolve(connection, &self.logind, subject).await;
                let resolved = match resolved {
                    Ok(resolved) if resolved.session.as_ref() == Some(&own) => resolved,
                    _ => {
                        return Err(Error::Failed(
                            "Passed session and the session the caller is in differs. They must \
                             be equal for now."
                                .into(),
                        ));
                    }
                };

                (resolved, Scope::Session(own))
            }
            "unix-process" => {
                let resolved = subject::resolve(connection, &self.logind, subject).await?;
                // A `unix-process` subject resolves with its process.
                let Some(process) = resolved.process else {
                    return Err(Error::Failed("Process not found".into()));
                };

                (resolved, Scope::Process(process))
            }
            "system-bus-name" => {
                return Err(Error::Failed(
                    "Only unix-process and unix-session subjects can be used for authentication \
                     agents."
                        .into(),
                ));
            }
            kind => return Err(subject::unknown_kind(kind)),
        };
        if caller.uid != self.root && (resolved.uid != caller.uid || !resolved.uid_matches) {
            return Err(Error::Failed(
                "User of caller and user of subject differs.".into(),
            ));
        }

        Ok((scope, resolved.uid))
    }

    /// The session of the process of `caller`, as logind tells it: the one that it's in, else its
    /// user's display session (see [`logind::session_of_process`]).
    ///
    /// A caller whose process has gone is in none, and so is one whose session logind can't
    /// tell, as for polkitd.
    async fn callers_session(
        &self,
        connection: &Connection,
        caller: &Caller,
    ) -> Result<OwnedObjectPath, Error> {
        let session = match caller.process {
            Some(process) => {
                let session = logind::session_of_process(connection, &self.logind, process.pid)
                    .await
                    .ok()
                    .flatten();
                // logind looked the session up by the pid, which another process can have taken
                // since the caller was resolved, and that process's session isn't the caller's.
                session.filter(|_| subject::ensure_unchanged(&process).is_ok())
            }
            None => None,
        };

        session.ok_or_else(|| Error::Failed("Cannot determine session the caller is in".into()))
    }

    /// Withdraws `registration`, which the connection with the unique name `owner` made, and
    /// fails, if that connection has left the bus.
    ///
    /// A connection can leave while its agent registers, and its departure be handled before its
    /// agent is in, which would then stay. Asked after that, the bus either tells that the
    /// connection has left, or tells of its departure after it answers, for [`forget_departed`]
    /// to handle.
    async fn withdraw_if_gone(
        &self,
        connection: &Connection,
        registration: Registration,
        owner: &UniqueName<'_>,
    ) -> Result<(), Error> {
        let on_bus = on_bus(connection, owner).await;
        if let Ok(true) = on_bus {
            return Ok(());
        }
        // Whatever the failure, the agent of a call that fails isn't registered.
        self.agents.withdraw(registration);
        on_bus?;

        Err(Error::Failed("The caller left the bus".into()))
    }

    /// Fails, with polkitd's error, unless the caller of the call with `header` is root, as
    /// polkit's helper is.
    async fn ensure_root(&self, connection: &Connection, header: &Header<'_>) -> Result<(), Error> {
        let caller = subject::caller(connection, header).await?;
        if caller.uid != self.root {
            return Err(Error::Failed(
                "Only uid 0 may invoke this method. This incident has been logged.".into(),
            ));
        }

        Ok(())
    }
}

/// Whether the connection with the unique name `name` is on the bus that `connection` is on.
async fn on_bus(connection: &Connection, name: &UniqueName<'_>) -> Result<bool, Error> {
    let on_bus = DBusProxy::new(connection)
        .await?
        .name_has_owner(name.into())
        .await
        .map_err(zbus::Error::from)?;

    Ok(on_bus)
}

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

/// Whether `action_id` is one that polkit could have: 1 to 255 bytes of ASCII letters, digits,
/// `.`, `-` and `_`.
fn is_action_id(action_id: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');

    (1..=255).contains(&action_id.len()) && action_id.bytes().all(allowed)
}

/// The result for a subject that could authenticate, but isn't to be asked, in a check with
/// `details` (see [`result_details`]).
fn challenge(details: &HashMap<&str, &str>) -> AuthorizationResult<'static> {
    AuthorizationResult {
        is_authorized: false,
        is_challenge: true,
        details: result_details(details),
    }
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

/// Whether the `options` of an authentication agent's registration make it a fallback agent: a
/// `fallback` that is `true`.
///
/// A `fallback` of any other type is no fallback, as for polkitd, and no other option means
/// anything.
fn fallback(options: &HashMap<&str, Variant<'_>>) -> bool {
    matches!(options.get("fallback"), Some(Variant::Bool(true)))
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
    use crate::{
        proc,
        subject::{Caller, Process},
        tests::{OTHER_UID, Root, Setup, calls, next_now, own_uid, while_checking},
    };
    use std::{
        future::poll_fn,
        mem,
        pin::Pin,
        process,
        sync::{Arc, Mutex},
        task::{Context, Poll, Waker},
    };
    use zbus::{MatchRule, Message, MessageStream, ObjectPath, Variant, message::Type};
    use zbus_polkit::policykit1::agent::Request;

    #[tokio::test]
    async fn a_check_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // The bus sets the sender of each call that it passes on, so this one bypasses it.
        let call = Message::method_call(PATH, "CheckAuthorization")
            .build(&())
            .unwrap();

        // Whether it could be cancelled or not.
        for cancellation_id in ["", "cancel-me"] {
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
                    cancellation_id,
                )
                .await;

            assert_eq!(result, Err(no_sender()), "{cancellation_id:?}");
        }
    }

    #[tokio::test]
    async fn a_cancellation_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        let call = Message::method_call(PATH, "CancelCheckAuthorization")
            .build(&())
            .unwrap();

        let result = authority
            .cancel_check_authorization(call.header(), "cancel-me")
            .await;

        assert_eq!(result, Err(no_sender()));
    }

    #[tokio::test]
    async fn a_check_is_cancelled_as_its_caller_is_resolved() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        let sender = setup.client.unique_name().unwrap();
        let call = Message::method_call(PATH, "CheckAuthorization")
            .sender(sender)
            .build(&())
            .unwrap();
        // Root's process, which is authorized, unless the check is cancelled first.
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
        let mut check = pin!(authority.check_authorization(
            call.header(),
            &setup.client,
            subject,
            "org.freedesktop.policykit.exec",
            HashMap::new(),
            CheckAuthorizationFlags::empty(),
            "cancel-me",
        ));
        // As far as the bus's answer to who the caller is.
        let polled = check.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(polled.is_pending(), "{polled:?}");

        authority.cancellations.cancel(sender, "cancel-me").unwrap();

        let cancelled = Error::Cancelled("The authorization check was cancelled".into());
        assert_eq!(check.await, Err(cancelled));
        assert!(authority.cancellations.begin(sender, "cancel-me").is_ok());
    }

    #[tokio::test]
    async fn a_dropped_check_frees_its_cancellation_id() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        let sender = setup.client.unique_name().unwrap();
        let call = Message::method_call(PATH, "CheckAuthorization")
            .sender(sender)
            .build(&())
            .unwrap();
        {
            let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
            let mut check = pin!(authority.check_authorization(
                call.header(),
                &setup.client,
                subject,
                "org.freedesktop.policykit.exec",
                HashMap::new(),
                CheckAuthorizationFlags::empty(),
                "cancel-me",
            ));
            let polled = check.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "{polled:?}");
            assert!(authority.cancellations.begin(sender, "cancel-me").is_err());
        }

        assert!(authority.cancellations.begin(sender, "cancel-me").is_ok());
    }

    #[tokio::test]
    async fn an_answer_that_waits_with_the_cancellation_does_not_save_the_check() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // The agent's connection, which serves nothing, so that the test answers its calls.
        let agent = setup.connect().await;
        let _ = register_for_c1(&authority, &agent).await;
        let mut begins = pin!(calls(&agent, "BeginAuthentication").await);
        let agent_name = BusName::from(agent.unique_name().unwrap().as_ref());
        let mut answers = pin!(returns_from(&agent, &agent_name).await);
        let sender = setup.client.unique_name().unwrap();
        let call = Message::method_call(PATH, "CheckAuthorization")
            .sender(sender)
            .build(&())
            .unwrap();
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
        let mut check = pin!(authority.check_authorization(
            call.header(),
            &setup.client,
            subject,
            "org.freedesktop.policykit.exec",
            HashMap::new(),
            INTERACTIVE,
            "cancel-me",
        ));
        let begin = while_checking(check.as_mut(), next(begins.as_mut())).await;
        // A response that is accepted, and the agent's answer that it succeeded, which reaches the
        // check's connection while the check isn't polled.
        let body = begin.body();
        let request: Request<'_> = body.deserialize().unwrap();
        let root = Identity::new_for_unix_user(0);
        authority
            .agents
            .respond(&request.cookie, Some(own_uid()), &root)
            .unwrap();
        agent.reply(&begin.header(), &()).await.unwrap();
        next(answers.as_mut()).await;

        authority.cancellations.cancel(sender, "cancel-me").unwrap();

        let cancelled = Error::Cancelled("The authorization check was cancelled".into());
        assert_eq!(check.await, Err(cancelled));
    }

    #[tokio::test]
    async fn a_check_cancelled_as_logind_answers_it_asks_no_agent() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // The agent's connection, which serves nothing: the test only looks at what it's asked.
        let agent = setup.connect().await;
        let _ = register_for_c1(&authority, &agent).await;
        let mut begins = pin!(calls(&agent, "BeginAuthentication").await);
        // logind holds its answer to the check, which asks for the session of the subject's
        // process, until the test releases it.
        let (stalled, released) = (Arc::new(Flag::default()), Arc::new(Flag::default()));
        setup.logind_stall.arm({
            let (stalled, released) = (Arc::clone(&stalled), Arc::clone(&released));

            async move {
                stalled.raise();
                released.raised().await;
            }
        });
        let mut answers = pin!(returns_from(&setup.client, &setup.logind).await);
        let sender = setup.client.unique_name().unwrap();
        let call = Message::method_call(PATH, "CheckAuthorization")
            .sender(sender)
            .build(&())
            .unwrap();
        let subject = Subject::new_for_pid(process::id(), None, None).unwrap();
        let mut check = pin!(authority.check_authorization(
            call.header(),
            &setup.client,
            subject,
            "org.freedesktop.policykit.exec",
            HashMap::new(),
            INTERACTIVE,
            "cancel-me",
        ));
        while_checking(check.as_mut(), stalled.raised()).await;
        // logind's answer reaches the check's connection while the check isn't polled.
        released.raise();
        next(answers.as_mut()).await;

        authority.cancellations.cancel(sender, "cancel-me").unwrap();

        let cancelled = Error::Cancelled("The authorization check was cancelled".into());
        assert_eq!(check.await, Err(cancelled));
        // A round trip to the bus from the connection that the agent would have been asked
        // through, after which the call that asked it would be there.
        DBusProxy::new(&agent)
            .await
            .unwrap()
            .get_id()
            .await
            .unwrap();
        assert!(next_now(begins.as_mut()).is_none());
    }

    #[tokio::test]
    async fn an_agent_is_the_callers_for_its_subjects_user() {
        // Root, for its process passed with another user's uid: the agent is for that user, as in
        // polkitd, where pkexec registers its own agent as root for the user that runs it.
        let setup = Setup::new(Root::Me).await;
        let proxy = setup.proxy().await;
        let subject =
            Subject::new_for_pid(process::id(), None, Some(OTHER_UID.cast_signed())).unwrap();
        let options = HashMap::from([("fallback", Variant::from(true))]);
        proxy
            .register_authentication_agent_with_options(&subject, "", AGENT_PATH.as_str(), &options)
            .await
            .unwrap();
        let session = Subject::new_for_unix_session("c1");
        proxy
            .register_authentication_agent(&session, "", AGENT_PATH.as_str())
            .await
            .unwrap();
        let process = Process {
            pid: process::id(),
            start_time: proc::start_time(process::id()).unwrap(),
        };
        let c1 = ObjectPath::try_from(C1).unwrap();

        let authority = setup.authority.get().await;
        let by_process = authority.agents.for_process(&process).unwrap();
        let by_session = authority.agents.for_session(&c1).unwrap();

        // Each is reached at the caller's name, at the path that it registered. The session is the
        // test's user's.
        let client = setup.client.unique_name().unwrap();
        let cases = [
            (by_process, OTHER_UID, true),
            (by_session, own_uid(), false),
        ];
        for (picked, uid, fallback) in cases {
            assert_eq!(picked.proxy.inner().destination().as_str(), client.as_str());
            assert_eq!(*picked.proxy.inner().path(), AGENT_PATH);
            assert_eq!(picked.uid, uid);
            assert_eq!(picked.fallback, fallback);
        }
    }

    #[test]
    fn a_connection_departs_with_its_unique_name_alone() {
        // What the bus tells when a connection leaves, when one releases a well-known name,
        // which leaves the connection on the bus, and when a connection arrives.
        let cases = [
            (":1.42", ":1.42", "", Some(":1.42")),
            ("org.example.Agent", ":1.42", "", None),
            (":1.42", "", ":1.42", None),
        ];

        for (name, old_owner, new_owner, expected) in cases {
            let message = Message::signal(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
            )
            .build(&(name, old_owner, new_owner))
            .unwrap();
            let signal = NameOwnerChanged::from_message(message).unwrap();

            let departed = departed(&signal).unwrap();

            assert_eq!(departed.as_deref(), expected, "{name}");
        }
    }

    #[test]
    fn action_ids_are_polkits() {
        let longest = "a".repeat(255);
        for id in [
            "org.freedesktop.policykit.exec",
            "a",
            "A-Z_a-z.0-9",
            &longest,
        ] {
            assert!(is_action_id(id), "{id}");
        }
        let too_long = "a".repeat(256);
        let others = [
            "",
            &too_long,
            "org.example run",
            "org.example\nrun",
            "org.exämple.run",
            "org/example/run",
            "$(program)",
        ];
        for id in others {
            assert!(!is_action_id(id), "{id:?}");
        }
    }

    #[test]
    fn only_a_true_boolean_makes_a_fallback() {
        let cases = [
            (Some(Variant::from(true)), true),
            (Some(Variant::from(false)), false),
            (None, false),
            (Some(Variant::from("true")), false),
            (Some(Variant::from(1u32)), false),
            // A boolean in a variant isn't one, as GLib looks it up for polkitd.
            (Some(Variant::Variant(Box::new(Variant::from(true)))), false),
        ];

        for (value, expected) in cases {
            let options = HashMap::from_iter(value.map(|value| ("fallback", value)));

            assert_eq!(fallback(&options), expected, "{options:?}");
        }
    }

    #[tokio::test]
    async fn a_caller_without_a_process_is_in_no_session() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // Though its user has a display session.
        let caller = Caller {
            uid: own_uid(),
            process: None,
            name: setup.client.unique_name().unwrap().clone(),
        };

        let session = authority.callers_session(&setup.client, &caller).await;

        assert_eq!(session, Err(no_session()));
    }

    #[tokio::test]
    async fn a_caller_outside_sessions_and_displays_is_in_no_session() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // A process that no session holds, of a user without a display session.
        let caller = Caller {
            uid: OTHER_UID,
            process: Some(Process {
                pid: u32::MAX,
                start_time: 1,
            }),
            name: setup.client.unique_name().unwrap().clone(),
        };

        let session = authority.callers_session(&setup.client, &caller).await;

        assert_eq!(session, Err(no_session()));
    }

    #[tokio::test]
    async fn a_user_may_not_register_for_a_matching_process_of_another_user() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // A caller of another user than the test's, which isn't root.
        let caller = Caller {
            uid: OTHER_UID,
            process: None,
            name: setup.client.unique_name().unwrap().clone(),
        };
        // The test's process, passed with the uid that it runs as.
        let subject =
            Subject::new_for_pid(process::id(), None, Some(own_uid().cast_signed())).unwrap();

        let result = authority
            .agent_scope(&setup.client, &caller, &subject)
            .await;

        assert_eq!(result, Err(other_user()));
    }

    #[tokio::test]
    async fn a_user_may_not_register_for_another_users_session_that_it_is_in() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        // A process of another user than the test's in the test user's session, as `su` leaves
        // one.
        let caller = Caller {
            uid: OTHER_UID,
            process: Some(Process {
                pid: process::id(),
                start_time: proc::start_time(process::id()).unwrap(),
            }),
            name: setup.client.unique_name().unwrap().clone(),
        };
        let session = Subject::new_for_unix_session("c1");

        let result = authority
            .agent_scope(&setup.client, &caller, &session)
            .await;

        assert_eq!(result, Err(other_user()));
    }

    #[tokio::test]
    async fn an_agent_is_withdrawn_when_the_bus_cannot_be_asked() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        let registration = register_for_c1(&authority, &setup.client).await;
        // The connection that the bus is to be asked on.
        let closed = setup.connect().await;
        closed.clone().close().await.unwrap();
        let owner = setup.client.unique_name().unwrap();

        let result = authority
            .withdraw_if_gone(&closed, registration, owner)
            .await;

        assert!(matches!(result, Err(Error::ZBus(_))), "{result:?}");
        let c1 = ObjectPath::try_from(C1).unwrap();
        assert!(authority.agents.for_session(&c1).is_none());
    }

    #[tokio::test]
    async fn an_agent_whose_caller_leaves_as_it_registers_is_withdrawn() {
        let setup = Setup::new(Root::Me).await;
        let authority = Authority::new(own_uid(), setup.logind.clone(), setup.userdb.clone());
        let leaving = setup.connect().await;
        let name = leaving.unique_name().unwrap().clone();
        let call = Message::method_call(PATH, "RegisterAuthenticationAgent")
            .sender(&name)
            .build(&())
            .unwrap();
        let watching = setup.connect().await;
        // Once resolved, the caller leaves as its session is looked up, which logind tells only
        // after the bus has let the caller's name go.
        setup.logind_stall.arm(async move {
            let dbus = DBusProxy::new(&watching).await.unwrap();
            let mut left = pin!(
                dbus.receive_name_owner_changed_with_args(&[(0, name.as_str()), (2, "")])
                    .await
                    .unwrap()
            );
            leaving.close().await.unwrap();
            left.next().await.unwrap();
        });
        let emitter = SignalEmitter::new(&setup.client, PATH).unwrap();
        let session = Subject::new_for_unix_session("c1");

        let result = authority
            .register_agent(
                &call.header(),
                &emitter,
                &session,
                AGENT_PATH.as_str(),
                false,
            )
            .await;

        assert_eq!(result, Err(Error::Failed("The caller left the bus".into())));
        let c1 = ObjectPath::try_from(C1).unwrap();
        assert!(authority.agents.for_session(&c1).is_none());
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

    /// Registers an agent at [`AGENT_PATH`] of `connection` for the session [`C1`] with
    /// `authority`, past the checks of a call.
    async fn register_for_c1(authority: &Authority, connection: &Connection) -> Registration {
        let owner = connection.unique_name().unwrap().clone();
        let proxy = AuthenticationAgentProxy::builder(connection)
            .destination(owner.clone())
            .path(AGENT_PATH)
            .build()
            .await
            .unwrap();
        let scope = Scope::Session(ObjectPath::try_from(C1).unwrap().into());
        let path = AGENT_PATH.into();

        authority
            .agents
            .register(scope, owner, path, own_uid(), false, proxy)
            .unwrap()
    }

    /// polkitd's error for a subject of another user than the caller's.
    fn other_user() -> Error {
        Error::Failed("User of caller and user of subject differs.".into())
    }

    /// polkitd's error for a caller whose session it can't tell.
    fn no_session() -> Error {
        Error::Failed("Cannot determine session the caller is in".into())
    }

    /// The error for a call that doesn't come through the bus, which would have set its sender.
    fn no_sender() -> Error {
        Error::Failed("The call has no sender".into())
    }

    /// The method returns that come from `sender`, as they reach `connection`.
    async fn returns_from(connection: &Connection, sender: &BusName<'_>) -> MessageStream {
        let rule = MatchRule::builder()
            .msg_type(Type::MethodReturn)
            .sender(sender.clone())
            .build()
            .unwrap();

        MessageStream::for_match_rule(rule, connection, None)
            .await
            .unwrap()
    }

    /// The next message of `stream`, once it's there.
    async fn next(mut stream: Pin<&mut MessageStream>) -> Message {
        stream.next().await.unwrap().unwrap()
    }

    /// A flag that tasks can wait for, until it's raised.
    #[derive(Default)]
    struct Flag(Mutex<Raised>);

    /// Whether a [`Flag`] is raised, and the wakers of the tasks that wait for it.
    #[derive(Default)]
    struct Raised {
        raised: bool,
        wakers: Vec<Waker>,
    }

    impl Flag {
        /// Raises the flag, and wakes the tasks that wait for it.
        fn raise(&self) {
            let wakers = {
                let mut flag = self.0.lock().unwrap();
                flag.raised = true;

                mem::take(&mut flag.wakers)
            };
            wakers.into_iter().for_each(Waker::wake);
        }

        /// Waits until the flag is raised.
        async fn raised(&self) {
            poll_fn(|cx| {
                let mut flag = self.0.lock().unwrap();
                if flag.raised {
                    return Poll::Ready(());
                }
                flag.wakers.push(cx.waker().clone());

                Poll::Pending
            })
            .await;
        }
    }

    /// The flags of a check that the subject's agent is to be asked for, if it comes to that, and
    /// that has root checked too.
    const INTERACTIVE: CheckAuthorizationFlags = CheckAuthorizationFlags::ALLOW_USER_INTERACTION
        .union(CheckAuthorizationFlags::ALWAYS_CHECK);

    /// The path of the agents that the tests register, which nothing serves.
    const AGENT_PATH: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/AuthenticationAgent");

    /// The object path of the fake logind's session `c1`, which holds the test's process.
    const C1: &str = "/org/freedesktop/login1/session/c1";

    /// The uid trusted as root.
    const ROOT: u32 = 0;

    /// The uid of a user other than root.
    const UID: u32 = 1000;
}
