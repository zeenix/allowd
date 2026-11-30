//! The authentication agents that are registered, each for a process or a session.

use crate::subject::Process;
use std::sync::{Mutex, MutexGuard, PoisonError};
use zbus::{
    ObjectPath, OwnedObjectPath,
    names::{OwnedUniqueName, UniqueName},
};
use zbus_polkit::policykit1::{AuthenticationAgentProxy, Error};

/// What an agent is registered for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// A process, told apart from those that had its pid before it or get it after it.
    Process(Process),
    /// A session, by its object path in logind.
    Session(OwnedObjectPath),
}

/// The registered agents, at most one for each scope.
#[derive(Default)]
pub struct Agents {
    registry: Mutex<Registry>,
}

/// An agent, as picked to authenticate a subject.
pub struct Picked {
    /// The agent, at the connection and path that it registered.
    pub proxy: AuthenticationAgentProxy<'static>,
    /// The uid of the user that the agent is for: the user of the subject that it registered for.
    pub uid: u32,
    /// Whether the agent is only to authenticate where no other agent is registered.
    pub fallback: bool,
}

/// An agent that was unregistered.
pub struct Unregistered {
    /// The agent, at the connection and path that it registered.
    pub proxy: AuthenticationAgentProxy<'static>,
    /// The cookies of the authentications that it had in progress, which are to be cancelled.
    pub cookies: Vec<Box<str>>,
}

/// The registration of an agent, told apart from any other, even a later one of its connection
/// for its scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration(u64);

impl Agents {
    /// Registers for `scope` the agent at `path` of the connection with the unique name `owner`,
    /// which `proxy` calls.
    ///
    /// `uid` is the uid of the user that the agent is for, and `fallback` whether the agent is only
    /// to authenticate where no other agent is registered. Fails if an agent is registered for
    /// `scope` already, and otherwise tells the registration, for [`Agents::withdraw`].
    pub fn register(
        &self,
        scope: Scope,
        owner: OwnedUniqueName,
        path: OwnedObjectPath,
        uid: u32,
        fallback: bool,
        proxy: AuthenticationAgentProxy<'static>,
    ) -> Result<Registration, Error> {
        // Under one lock, so that of two registrations for a scope, one fails.
        let mut registry = self.lock();
        vacant(&registry.agents, &scope)?;
        registry.serial += 1;
        let registration = Registration(registry.serial);
        registry.agents.push(Agent {
            registration,
            scope,
            owner,
            path,
            uid,
            fallback,
            proxy,
        });

        Ok(registration)
    }

    /// Fails as [`Agents::register`] does if an agent is registered for `scope` already.
    pub fn ensure_vacant(&self, scope: &Scope) -> Result<(), Error> {
        vacant(&self.lock().agents, scope)
    }

    /// Withdraws `registration`, if its agent is still registered.
    ///
    /// A later registration for the same scope stays, even one of the same connection.
    pub fn withdraw(&self, registration: Registration) {
        self.lock()
            .agents
            .retain(|agent| agent.registration != registration);
    }

    /// Unregisters the agent for `scope`, which must be at `path` of the connection with the
    /// unique name `owner`.
    pub fn unregister(
        &self,
        scope: &Scope,
        owner: &UniqueName<'_>,
        path: &str,
    ) -> Result<Unregistered, Error> {
        let mut registry = self.lock();
        let registered = &mut registry.agents;
        let Some(index) = registered.iter().position(|agent| agent.scope == *scope) else {
            return Err(Error::Failed("No such agent registered".into()));
        };
        let agent = &registered[index];
        if agent.owner != *owner {
            return Err(Error::Failed("System bus names do not match".into()));
        }
        // A path that isn't valid is one that doesn't match, as for polkitd.
        if agent.path.as_str() != path {
            return Err(Error::Failed("Object paths do not match".into()));
        }
        let Agent { proxy, .. } = registered.swap_remove(index);

        Ok(Unregistered {
            proxy,
            cookies: Vec::new(),
        })
    }

    /// Forgets the agents of the connection with the unique name `owner`, which has left the bus,
    /// and tells whether it had any.
    pub fn forget(&self, owner: &UniqueName<'_>) -> bool {
        let mut registry = self.lock();
        let registered = &mut registry.agents;
        let count = registered.len();
        registered.retain(|agent| agent.owner != *owner);

        registered.len() != count
    }

    /// The agent registered for `process`.
    pub fn for_process(&self, process: &Process) -> Option<Picked> {
        self.picked(|scope| matches!(scope, Scope::Process(own) if own == process))
    }

    /// The agent registered for the session with the object path `session`.
    pub fn for_session(&self, session: &ObjectPath<'_>) -> Option<Picked> {
        self.picked(
            |scope| matches!(scope, Scope::Session(own) if own.as_str() == session.as_str()),
        )
    }

    /// The agent registered for the scope that `is_scope` holds for.
    fn picked<F>(&self, is_scope: F) -> Option<Picked>
    where
        F: Fn(&Scope) -> bool,
    {
        let registry = self.lock();
        let agent = registry
            .agents
            .iter()
            .find(|agent| is_scope(&agent.scope))?;

        Some(Picked {
            proxy: agent.proxy.clone(),
            uid: agent.uid,
            fallback: agent.fallback,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        // Nothing panics while it's locked, so a panic can't have left it half-changed.
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The registered agents, and the serial of the latest registration.
#[derive(Default)]
struct Registry {
    agents: Vec<Agent>,
    serial: u64,
}

/// A registered agent.
struct Agent {
    registration: Registration,
    scope: Scope,
    /// The unique name of the agent's connection.
    owner: OwnedUniqueName,
    /// The object path of the agent on its connection.
    path: OwnedObjectPath,
    /// The uid of the user that the agent is for.
    uid: u32,
    /// Whether the agent is only to authenticate where no other agent is registered.
    fallback: bool,
    proxy: AuthenticationAgentProxy<'static>,
}

/// Fails with polkitd's error if one of the `registered` agents is for `scope`.
fn vacant(registered: &[Agent], scope: &Scope) -> Result<(), Error> {
    if registered.iter().any(|agent| agent.scope == *scope) {
        return Err(Error::Failed(
            "An authentication agent already exists for the given subject".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Connection;

    #[tokio::test]
    async fn agents_are_picked_by_their_scope() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let process = Process {
            pid: PID,
            start_time: START_TIME,
        };
        let session = session_path("c1");
        register(&agents, &connection, Scope::Process(process), true).await;
        register(&agents, &connection, Scope::Session(session.clone()), false).await;

        let by_process = agents.for_process(&process).unwrap();
        let by_session = agents.for_session(&session).unwrap();

        assert_eq!((by_process.uid, by_process.fallback), (UID, true));
        assert_eq!((by_session.uid, by_session.fallback), (UID, false));
        for picked in [by_process, by_session] {
            assert_eq!(*picked.proxy.inner().path(), PATH);
        }
        // Not for another process with the pid, nor for another session.
        let replaced = Process {
            pid: PID,
            start_time: START_TIME + 1,
        };
        assert!(agents.for_process(&replaced).is_none());
        assert!(agents.for_session(&session_path("c2")).is_none());
    }

    #[tokio::test]
    async fn an_unregistered_agent_is_handed_back() {
        let connection = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        register(&agents, &connection, scope.clone(), false).await;
        let owner = connection.unique_name().unwrap();

        let unregistered = agents.unregister(&scope, owner, PATH.as_str()).unwrap();

        assert_eq!(*unregistered.proxy.inner().path(), PATH);
        assert!(unregistered.cookies.is_empty());
        assert!(agents.for_session(&session_path("c1")).is_none());
    }

    #[tokio::test]
    async fn withdrawing_a_registration_leaves_a_newer_one() {
        let leaving = Connection::session().await.unwrap();
        let staying = Connection::session().await.unwrap();
        let agents = Agents::default();
        let scope = Scope::Session(session_path("c1"));
        let first = register(&agents, &leaving, scope.clone(), false).await;
        // Its connection's departure is handled, and another connection registers for the scope.
        assert!(agents.forget(leaving.unique_name().unwrap()));
        let second = register(&agents, &staying, scope, true).await;

        agents.withdraw(first);

        assert!(agents.for_session(&session_path("c1")).unwrap().fallback);
        agents.withdraw(second);
        assert!(agents.for_session(&session_path("c1")).is_none());
    }

    #[tokio::test]
    async fn forgetting_a_connection_forgets_its_agents_alone() {
        let leaving = Connection::session().await.unwrap();
        let staying = Connection::session().await.unwrap();
        let agents = Agents::default();
        let process = |pid| Process {
            pid,
            start_time: START_TIME,
        };
        register(&agents, &leaving, Scope::Process(process(PID)), false).await;
        let session = Scope::Session(session_path("c1"));
        register(&agents, &leaving, session, false).await;
        register(&agents, &staying, Scope::Process(process(PID + 1)), false).await;
        let name = leaving.unique_name().unwrap();

        assert!(agents.forget(name));

        assert!(agents.for_process(&process(PID)).is_none());
        assert!(agents.for_session(&session_path("c1")).is_none());
        assert!(agents.for_process(&process(PID + 1)).is_some());
        // Nothing is left to forget of it.
        assert!(!agents.forget(name));
    }

    /// Registers an agent for [`UID`] at [`PATH`] of `connection` for `scope`.
    async fn register(
        agents: &Agents,
        connection: &Connection,
        scope: Scope,
        fallback: bool,
    ) -> Registration {
        let owner = connection.unique_name().unwrap().clone();
        let proxy = AuthenticationAgentProxy::builder(connection)
            .destination(owner.clone())
            .path(PATH)
            .build()
            .await
            .unwrap();
        let path = PATH.into();

        agents
            .register(scope, owner, path, UID, fallback, proxy)
            .unwrap()
    }

    /// The object path of the logind session with the ID.
    fn session_path(id: &str) -> OwnedObjectPath {
        ObjectPath::try_from(format!("/org/freedesktop/login1/session/{id}"))
            .unwrap()
            .into()
    }

    /// The path that the agents of the tests are at.
    const PATH: ObjectPath<'static> =
        ObjectPath::from_static_str_unchecked("/org/freedesktop/PolicyKit1/AuthenticationAgent");

    /// The pid of the process that the tests register an agent for.
    const PID: u32 = 4321;

    /// The start time of the process that the tests register an agent for.
    const START_TIME: u64 = 1234;

    /// The uid of the user of the tests' agents.
    const UID: u32 = 1000;
}
