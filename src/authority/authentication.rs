//! Authentication through agents: the agent that a subject authenticates through, what it's
//! asked, and what the check makes of its answer.

use super::{
    Authority,
    agents::{NotBegun, Picked},
    challenge, result_details,
};
use crate::{
    cookie::Cookie,
    logind, rules,
    subject::{self, Caller, Resolved},
};
use std::collections::HashMap;
use zbus::{Connection, Str};
use zbus_polkit::policykit1::{AuthenticationAgentProxy, AuthorizationResult, Error, Identity};

/// An authentication that an agent was asked for, which the agent can be told to cancel.
pub(super) struct Asked {
    /// The agent, at the connection and path that it registered.
    proxy: AuthenticationAgentProxy<'static>,
    cookie: Cookie,
}

impl Authority {
    /// The agent that `subject` authenticates through, as polkitd picks it: the agent registered
    /// for the subject's process, unless it's a fallback agent; else the agent registered for the
    /// subject's session; else that fallback agent. Unlike polkitd, which asks no agent for a
    /// subject without a session, allowd asks that fallback agent for one too.
    ///
    /// A `unix-session` subject's session is itself. Any other subject's is that of its process,
    /// as logind tells it, and none where logind can't tell. Fails if the process has gone, or
    /// another process has its pid, after logind looked it up.
    pub(super) async fn agent_for(
        &self,
        connection: &Connection,
        subject: &Resolved,
    ) -> Result<Option<Picked>, Error> {
        let process_agent = subject
            .process
            .and_then(|process| self.agents.for_process(&process));
        let fallback = match process_agent {
            Some(agent) if !agent.fallback => return Ok(Some(agent)),
            fallback => fallback,
        };
        let session = match (&subject.session, subject.process) {
            (Some(session), _) => Some(session.clone()),
            (None, Some(process)) => {
                let session =
                    logind::session_of_process(connection, &self.logind, process.pid).await;
                // logind looked the session up by the pid, which another process can have taken
                // since the subject was resolved, and that process's session isn't the subject's.
                subject::ensure_unchanged(&process)?;

                session.ok().flatten()
            }
            (None, None) => None,
        };

        Ok(session
            .and_then(|session| self.agents.for_session(&session))
            .or(fallback))
    }

    /// Has `agent` authenticate one of the administrators for the check of `subject`, by `caller`
    /// with `details`, for the action with `action_id`, and tells what the check comes to.
    ///
    /// The subject is authorized if polkit's helper responded for the authentication (see
    /// [`Agents::respond`](super::agents::Agents::respond)) before the agent was done with it, and
    /// the agent tells that it succeeded. A dismissal by the agent's user is told in the result's
    /// details. An agent that isn't registered any more, as it unregistered or left the bus
    /// since it was picked, is no agent: the subject is a challenge.
    ///
    /// `asked` holds the authentication while the agent is asked for it, so that the agent can be
    /// told to cancel it, should the check be cancelled before the agent answers. An agent whose
    /// answer crosses the cancellation may be told too, which it takes for an unknown cookie.
    pub(super) async fn authenticate(
        &self,
        agent: Picked,
        caller: &Caller,
        subject: &Resolved,
        action_id: &str,
        details: &HashMap<&str, &str>,
        asked: &mut Option<Asked>,
    ) -> Result<AuthorizationResult<'static>, Error> {
        let administrators = rules::administrators(&self.userdb, subject.uid)
            .await
            .map_err(|e| {
                Error::Failed(
                    format!("Cannot look the administrators of the system up: {e}").into(),
                )
            })?;
        let identities: Vec<_> = administrators
            .iter()
            .copied()
            .map(Identity::new_for_unix_user)
            .collect();
        let message = message(action_id, details);
        let icon_name = details.get("polkit.icon_name").copied().unwrap_or_default();
        // The pids of the caller's and the subject's processes, where they're known, and nothing of
        // the caller's details, as from polkitd.
        let caller_pid = caller.process.map(|process| process.pid.to_string());
        let subject_pid = subject.process.map(|process| process.pid.to_string());
        let pids = [
            ("polkit.caller-pid", &caller_pid),
            ("polkit.subject-pid", &subject_pid),
        ];
        let agent_details: HashMap<Str<'_>, Str<'_>> = pids
            .into_iter()
            .filter_map(|(key, pid)| Some((key.into(), pid.as_deref()?.into())))
            .collect();
        let authentication = loop {
            // No authentication without a cookie of its own.
            let cookie = Cookie::new().map_err(|e| {
                Error::Failed(format!("Cannot make a cookie for the authentication: {e}").into())
            })?;
            match self.agents.begin(cookie, &agent, &administrators) {
                Ok(authentication) => break authentication,
                Err(NotBegun::AgentGone) => return Ok(challenge(details)),
                // Another authentication in progress has it, so another is made.
                Err(NotBegun::CookieTaken) => (),
            }
        };
        let asking = asked.insert(Asked {
            proxy: agent.proxy,
            cookie: *authentication.cookie(),
        });
        let answer = asking
            .proxy
            .begin_authentication(
                action_id,
                &message,
                icon_name,
                &agent_details,
                authentication.cookie().as_str(),
                &identities,
            )
            .await;
        // The agent has answered, so it isn't to be told to cancel from here on.
        *asked = None;
        // A response either came before the authentication ends here, or is refused.
        let succeeded = authentication.succeeded();

        let mut details = result_details(details);
        let is_authorized = match answer {
            Ok(()) => succeeded,
            Err(Error::Cancelled(_)) => {
                details.insert("polkit.dismissed".into(), "true".into());

                false
            }
            // Any other error, such as the bus's for an agent that left it.
            Err(_) => false,
        };

        Ok(AuthorizationResult {
            is_authorized,
            is_challenge: false,
            details,
        })
    }
}

impl Asked {
    /// Has the agent cancel the authentication, without waiting for it to answer (see
    /// [`cancel`]).
    pub(super) async fn cancel(&self) -> zbus::Result<()> {
        cancel(&self.proxy, &self.cookie).await
    }
}

/// Has the agent that `proxy` calls cancel the authentication with `cookie`, without waiting for
/// it to answer.
///
/// The agent can be waiting itself for the call that has it cancel, as one that unregisters with
/// a blocking call is.
pub(super) async fn cancel(
    proxy: &AuthenticationAgentProxy<'_>,
    cookie: &Cookie,
) -> zbus::Result<()> {
    proxy
        .inner()
        .call_noreply("CancelAuthentication", &(cookie.as_str(),))
        .await
}

/// The message for an agent to show for the action with `action_id`: the `polkit.message` of
/// `details`, expanded (see [`expand`]), else one that names the action.
fn message(action_id: &str, details: &HashMap<&str, &str>) -> String {
    match details.get("polkit.message") {
        Some(message) => expand(message, details),
        None => format!("Authentication is required for {action_id}"),
    }
}

/// `message`, with each `$(key)` in it replaced by the value of `key` in `details`.
///
/// A key runs to the first `)` after its `$(`. A `$(key)` whose key isn't in `details` is kept as
/// it is, and so is a `$(` without a `)` after it. Values aren't expanded in turn.
fn expand(message: &str, details: &HashMap<&str, &str>) -> String {
    let mut expanded = String::with_capacity(message.len());
    let mut rest = message;
    while let Some((before, after)) = rest.split_once("$(") {
        let Some((key, after)) = after.split_once(')') else {
            break;
        };
        expanded.push_str(before);
        match details.get(key) {
            Some(value) => expanded.push_str(value),
            None => {
                expanded.push_str("$(");
                expanded.push_str(key);
                expanded.push(')');
            }
        }
        rest = after;
    }
    expanded.push_str(rest);

    expanded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_expanded() {
        let details = HashMap::from([("program", "id"), ("user", "root"), ("empty", "")]);
        let cases = [
            ("Run $(program)", "Run id"),
            ("$(program) as $(user)$(empty)!", "id as root!"),
            ("No keys", "No keys"),
            ("", ""),
        ];

        for (message, expected) in cases {
            assert_eq!(expand(message, &details), expected, "{message}");
        }
    }

    #[test]
    fn what_is_not_a_known_key_is_kept() {
        let details = HashMap::from([("program", "id"), ("$(program", "the key")]);
        let cases = [
            "Run $(command)",
            "Run $()",
            "Run $program",
            "Run $ (program)",
            "Run $(program",
            "Run (program)",
        ];

        for message in cases {
            assert_eq!(expand(message, &details), message);
        }
        // A key runs to the first `)`.
        assert_eq!(expand("Run $($(program))", &details), "Run the key)");
    }

    #[test]
    fn values_are_not_expanded_in_turn() {
        let details = HashMap::from([("program", "$(user)"), ("user", "root")]);

        assert_eq!(expand("Run $(program)", &details), "Run $(user)");
    }

    #[test]
    fn the_message_names_the_action_without_polkit_message() {
        let details = HashMap::from([("program", "id")]);

        assert_eq!(
            message("org.example.run", &details),
            "Authentication is required for org.example.run"
        );
        let details = HashMap::from([("polkit.message", "Run $(program)"), ("program", "id")]);
        assert_eq!(message("org.example.run", &details), "Run id");
    }
}
