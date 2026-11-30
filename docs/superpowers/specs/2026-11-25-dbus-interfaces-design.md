# D-Bus interfaces with a dummy policy

Issues: [#3](https://github.com/trifectatechfoundation/allowd/issues/3) and
[#4](https://github.com/trifectatechfoundation/allowd/issues/4). Tasks 1b and 1c of the NLnet plan:
the D-Bus service interface, and a stub daemon with hard-coded rules. They come in that order, in a
pull request each: first the interface, whose checks and authentication agents are stubs that
authorize no one, then the rest of this design.

## Intent

allowd serves polkit's `org.freedesktop.PolicyKit1.Authority` interface on the system bus, so that
polkit's existing clients (pkexec, pkcheck, systemd, udisks, desktop authentication agents) work
with it unchanged. Its policy is hard-coded until Task 2 brings declarative rules. It has to be
good enough for a live demo: allowd takes over from polkitd on a test machine, a user runs
`pkexec id`, authenticates through the desktop's agent (or pkexec's own text agent over SSH) and
gets a root shell's `id` output.

## Goals

- The Authority interface as polkitd 127/128 serves it (the introspection data compiled into
  `polkitbackendauthority.c`, not the XML in polkit's `data/`, which differs):
  - methods: `EnumerateActions`, `CheckAuthorization`, `CancelCheckAuthorization`,
    `RegisterAuthenticationAgent`, `RegisterAuthenticationAgentWithOptions`,
    `UnregisterAuthenticationAgent`, `AuthenticationAgentResponse`,
    `AuthenticationAgentResponse2`, `AuthenticationAgentResponse3`,
    `EnumerateTemporaryAuthorizations`, `RevokeTemporaryAuthorizations`,
    `RevokeTemporaryAuthorizationById`;
  - properties: `BackendName`, `BackendVersion`, `BackendFeatures`;
  - signal: `Changed`.
- A real authentication round trip: `CheckAuthorization` asks the agent that polkitd would pick,
  and polkit's existing helper (`polkit-agent-helper-1`) confirms: the setuid helper through
  `AuthenticationAgentResponse2`, the socket-activated one through `AuthenticationAgentResponse3`.
  The latter's call carries a handle to a pidfd that it doesn't attach, which zbus refuses, so
  only the setuid helper works with allowd as it stands (the README says so).
- Agents are picked as polkitd picks them: the agent registered for the subject's process, else
  the agent of the subject's logind session, else a fallback agent, which allowd also asks where
  the subject has no session.
- Hard-coded rules: uid 0 is authorized; everyone else has to authenticate as an administrator,
  as polkit's default rules have it: a member of the `wheel` group (polkit's administrators' group
  on most distributions), or of the `sudo` group (Debian's and Ubuntu's) where there's no `wheel`,
  and root where the group has no members.
- The security checks polkitd makes: who may check on behalf of whom, who may register an agent
  for what, and who may answer for an authentication, with which cookie and identity.
- Few allocations (see [Allocations](#allocations)).
- Tests that run allowd's service as it runs in production, on a bus: the session bus, which they
  expect to be there, with zbus_polkit's client and agent, and a fake logind, on it.

## Non-goals

- Actions: allowd reads no `.policy` files, so `EnumerateActions` returns polkit's own
  `org.freedesktop.policykit.exec` alone, and any action ID that a `.policy` file could give is
  accepted: 1 to 255 bytes of ASCII letters, digits, `.`, `-` and `_`. Any other fails with
  polkitd's "Action … is not registered". polkitd checks the shape of none, as it knows its
  actions from their files.
- Implicit authorizations, and the local/active session distinctions they depend on.
- Temporary authorizations: `BackendFeatures` is 0, `EnumerateTemporaryAuthorizations` returns
  none, and the revoke methods succeed with nothing to revoke.
- `org.freedesktop.LogControl1`, systemd units, D-Bus activation and policy files, installation.
- `Changed` for logind session changes.
- The agent helper: allowd's AI policy rules out writing it with an LLM, and allowd is meant to
  work with polkit's helper as it is.

## Anti-goals

- No rule may authorize a non-root subject without authentication: while allowd runs, it is the
  system's authority, and a permissive dummy would hand every local user systemd, udisks,
  NetworkManager and so on.
- No new runtime crates beyond those of the [dependency table](#constraints).

## Constraints

- Dependencies, measured with `cargo tree`:

  | Change | New crates |
  |---|---|
  | zbus 6.3 → 6.6, with `service` and `proxy` | none (zbus, zbus_macros, zbus_utils, zcheapstr) |
  | zbus_polkit 7.1, `default-features = false`, `tokio` | `static_assertions` |
  | futures-util 0.3.34, `default-features = false` | `futures-util`, `futures-task` |
  | dev: zbus_polkit `agent` | none |
  | libc 0.2, for Linux's `PIDFD_GET_INFO` ioctl | none |
  | zlink 0.9 (`proxy`, `tokio`, `tracing`), for userdb | 19: zlink's 5, `serde_json`, `tracing`, … |
  | serde 1, `derive`, for zlink's replies | none |
  | dev: zlink `service`, for a fake userdb | `zlink-idl` |

  `/proc` and `/dev/urandom` are read through std.
- The tests need a session bus, as zbus's do: a desktop session has one,
  `dbus-run-session -- cargo test` starts one elsewhere, and CI runs the tests that way, as zbus's
  CI does. The tests run in parallel on that one bus, next to whatever else is on it, so they own
  no well-known names: the authority and the fake logind are reached at their unique names, and
  allowd is given the name to reach logind at, as it's given the uid to trust as root.
- The pidfds the tests need are of the process at the bus's end of a connection's socket, which
  zbus reads (`SO_PEERPIDFD`, Linux 6.5 and later): the bus daemon, or systemd where it listens for
  the bus, a process of the test's user either way. std's own pidfd API isn't stable yet, and
  dbus-daemon only reports the pidfds of its clients since 1.16 (Ubuntu 24.04 has 1.14).
- The system bus policy (`org.freedesktop.PolicyKit1.conf`) lets only the `polkitd` user own
  `org.freedesktop.PolicyKit1` and send on the agent interface, so allowd runs as `polkitd`.
- zbus holds an interface's read lock for the whole of a `&self` method call, and its write lock
  for a `&mut self` one. A `CheckAuthorization` waits for the agent, while the helper's
  `AuthenticationAgentResponse2` comes in on the same object, so every method takes `&self`, the
  shared state sits behind a mutex that is never held across an `.await`, and each call keeps its
  own task (zbus's default, not `spawn = false`). Nothing write-locks the interface either (no
  `InterfaceRef::get_mut`): a writer queued behind a waiting check would hold up every call after
  it, the helper's response included.
- MSRV 1.100, edition 2024.
- The AI policy prefers humans to write security-critical code. Claude writes it here, in commits
  of its own, and the pull request lists it for focused human review (see
  [Security-critical code](#security-critical-code)).

## Approaches

For the interface:

- **allowd serves the interface itself (chosen).** allowd has its own `#[zbus::interface]` struct,
  built on zbus_polkit's types (`Subject`, `Identity`, `AuthorizationResult`,
  `CheckAuthorizationFlags`, `ActionDescription`, `TemporaryAuthorization`, `AuthorityFeatures`,
  `policykit1::Error`) and its `AuthenticationAgentProxy`. zbus_polkit only gets small additive
  changes. allowd's needs will change with Task 2, and this keeps that churn out of a published
  API; the interface can still move to zbus_polkit later.
- **A service-side `authority` feature in zbus_polkit** (`Authority<H: Handler>`, mirroring
  `agent`): protocol plumbing in zbus_polkit, policy in allowd. It would remove the hand-written
  interfaces of zbus_polkit's two test mocks (about 100 of their 250 lines), but adds public API to
  maintain while allowd's needs are still moving. Not now.
- **Own types in allowd**: rejected, as it duplicates what zbus_polkit already has.

For the tests:

- **The session bus (chosen)**, as zbus's tests use it. allowd runs as in production, so the tests
  go through what the bus reports for callers and bus names, unique names, and
  `NameOwnerChanged`. As the tests share the bus, allowd has to be told where logind is (see
  [Constraints](#constraints)).
- **A bus of each test's own, from dbus-daemon**: the tests would be isolated from each other, and
  the fake logind could own logind's name, but they would start a particular bus themselves,
  where tests should expect the bus to be there.
- **Socket pairs**: no bus needed, but allowd would need a peer-to-peer way to its callers'
  credentials, which only tests would use, and the tests a fake bus daemon. allowd only ever runs
  on a bus.
- **busd, in the test process**: no bus needed from outside, but 20 more crates as
  dev-dependencies (clap and its parts, anyhow, quick-xml, zoter, getrandom, …).

## Design

### Upstream changes

Part of this work, in a separate pull request that is merged before allowd's:

- **zbus_polkit**, which lacks two things of polkit's client side:
  - `AuthorityProxy::authentication_agent_response3(cookie, identity, subject)`, the method that
    polkit's socket-activated helper calls since polkit 127, which a helper or an agent built on
    zbus_polkit needs;
  - `CheckAuthorizationFlags::ALWAYS_CHECK` (2), the flag of polkit's client library
    (`POLKIT_CHECK_AUTHORIZATION_FLAGS_ALWAYS_CHECK`) that has root checked too.

zbus needs no change: allowd asks the bus for its callers' credentials, as polkitd does. The tests
make their bus-name subjects with zbus_polkit's `Subject::new_for_message_header`. zbus_polkit
7.1 has both.

### The process

`main` parses one option, `--replace`, connects to the system bus on a current-thread tokio
runtime, serves the authority at `/org/freedesktop/PolicyKit1/Authority`, and requests
`org.freedesktop.PolicyKit1` allowing replacement (as polkitd does), replacing the current owner
with `--replace`. It fails if the name is taken and `--replace` wasn't given, or the owner doesn't
allow replacement. It exits successfully when it loses the name, and fails when it loses its
connection to the bus. Until then, it forgets the agents of the names that leave the bus
(`NameOwnerChanged`).

### Components

- **Authority**: the interface, wiring the parts below together. It holds the uid it trusts as
  root (0, except in tests), the bus name it reaches logind at (`org.freedesktop.login1`, except
  in tests), the socket it reaches userdb at (`/run/systemd/userdb/io.systemd.Multiplexer`, except
  in tests) and the shared state, and makes its lookups on the bus it's served on.
- **Credentials and subjects**: the caller, and a subject, resolved to the uid of its user and,
  where there is one, its process:
  - `unix-process`: its user is the uid the caller passed with it, as in polkitd, and its
    process is the one that its pidfd names, or else its pid and start time. Unlike polkitd, which
    looks a missing or -1 uid up in `/proc` for a pid, allowd refuses such a subject: the uid that
    its process has then is no word of a client's, but whatever a setuid program may have set it
    to since:
    - with a pidfd: the pid, then the reads below, then a check that the pidfd still names that
      process; a start time passed with it is ignored, as in polkitd. The pid comes from Linux's
      `PIDFD_GET_INFO` ioctl, from 6.13 on, and before from `/proc/self/fdinfo/<fd>`, with a
      warning the first time: anyone with a copy of the pidfd can slow that read down by taking
      file locks on it, which polkitd, reading the fdinfo, is open to;
    - with a pid: a start time the caller passed must match `/proc/<pid>/stat` ("process with
      PID … has been replaced" otherwise), and one it didn't pass (0) is read from there.

    The process's current real uid, from `/proc/<pid>/status` and read between two reads of its
    start time that must agree, only decides whether the uid the caller passed "matches". Taking
    the subject's user from `/proc` instead would authorize as root a process that, since its
    caller vouched for it, has executed a setuid-root program which then set its real uid to 0
    (with `setuid(0)`, for instance).
  - `system-bus-name`, as which the caller is resolved too: the bus's `GetConnectionCredentials`,
    with the uid it reports, and the process of its `ProcessFD`, resolved as a pidfd above, where
    the bus gives one (dbus-daemon since 1.16, dbus-broker since 34), else of its `ProcessID`, as
    polkitd does. A name whose `ProcessFD` process has gone (a client that forked after
    connecting) has no process, never that of its `ProcessID`. Only unique names are subjects;
  - `unix-session`: logind (`GetSession`, then the session's `User`), refusing the IDs that
    logind resolves relative to its own caller (`""`, `self` and `auto`).

  As in polkitd, a `unix-process` subject's uid "matches" when the uid the caller passed is the
  process's current one; `system-bus-name` and `unix-session` subjects always match, as their uid
  comes from the bus or logind rather than from the caller.
- **Sessions**: a minimal logind client over D-Bus, at the name the Authority holds (`GetSession`,
  `GetSessionByPID`, `GetUserByPID`, a session's `User`, a user's `Display`). A process's session
  is `GetSessionByPID`, else the display session of the user that `GetUserByPID` gives, by the
  session or user manager that the process runs under, whatever its uid, as polkitd does through
  libsystemd. Sessions are compared by object path.
- **Users and groups**: a minimal client of userdb, systemd's user and group database, over
  Varlink (zlink), at the socket the Authority holds: `GetUserRecord`, `GetGroupRecord` and
  `GetMemberships`. userdbd's multiplexer answers for every database (`/etc/passwd` and
  `/etc/group`, systemd-homed, and NSS's, such as LDAP), where polkitd asks NSS.
- **Rules**: `uid 0 → authorized` unless `ALWAYS_CHECK`, with which root is treated like everyone
  else; anything else is a challenge for administrator authentication. The administrators are
  those of polkit's default rules, looked up afresh for each authentication: the members of the
  administrators' group, which is `wheel` if there's one, else `sudo` (polkit picks one of the two
  when it's built, by distribution), but root and those who aren't users, with the subject's user
  first if the group is its primary one, unless it's root; root, if they're none. Root, too, where
  userdbd doesn't run, with a warning the first time. The subject's own user is offered only if
  it's an administrator.
- **Agents**: the registry, the choice of agent for a subject, and the authentications in
  progress, each with its cookie, the identities offered (which the responses are checked
  against) and the uid of the agent's user. An agent's user is that of the subject it registered
  for, as in polkitd 125 and later, rather than the caller's: pkexec registers its own agent as
  root, for the process of the user who runs it. As in polkitd, the agent for a subject is:
  1. the agent registered for the subject's own process, matched by pid and start time (a
     bus-name subject by the process the bus reports for it), unless it's a fallback agent;
  2. else the agent registered for the subject's session;
  3. else the fallback agent of step 1, if there was one.

  Unlike polkitd, which asks no agent for a subject without a session, allowd goes on to step 3
  for one too, as polkit's [pull request 716](https://github.com/polkit-org/polkit/pull/716)
  proposes. There's at most one agent per process and per session, and `fallback` changes nothing
  about the registration checks.
- **Cancellations**: the `CheckAuthorization` calls that can be cancelled, by sender and
  cancellation ID.

### Behaviour

Errors are `policykit1::Error` variants, with polkitd's messages where it has one.

- **`CheckAuthorization`**:
  1. A non-empty cancellation ID is registered for the sender, or the call fails with
     `CancellationIdNotUnique`.
  2. The caller and the subject are resolved.
  3. The caller may go on if it's root, or if all three of these hold: the subject's uid is the
     caller's, the subject's uid matches, and no details were passed. Otherwise the call fails with
     `NotAuthorized`, with polkitd's message for details or the one for other identities. Action
     owners don't exist, as allowd reads no `.policy` files.
  4. An action ID of another shape fails, as [Non-goals](#non-goals) says.
  5. A root subject (for a `unix-process`, by the uid its caller passed) is authorized, unless the
     caller passed `ALWAYS_CHECK`: `(true, false, {})`.
  6. Otherwise, without `ALLOW_USER_INTERACTION`, or without an agent for the subject, it's a
     challenge: `(false, true, details)`, where `details` are, as from polkitd, the check's own,
     with `polkit.result = "auth_admin"`, what the rules come to.
  7. Otherwise the agent is asked: `BeginAuthentication` with the action ID, the message, the icon
     name, `polkit.caller-pid` and `polkit.subject-pid` as details, a cookie, and the
     administrators as identities. The message is the details' `polkit.message` with `$(key)`
     expanded from the details, else a generic one naming the action; the icon is the details'
     `polkit.icon_name`, else none.
  8. If `BeginAuthentication` returned successfully, a valid response for the cookie came in
     before it did, and the agent was still registered when it returned, the result is
     `(true, false, details)`, with the `details` of step 6. Otherwise it's
     `(false, false, details)`, with `polkit.dismissed = "true"` too if the agent returned
     `Cancelled`; any other error of the agent's, its absence from the bus included, also ends
     there, as in polkitd.

  A check that is cancelled before it ends fails with `Cancelled`, even after a valid response,
  where polkitd replies `(false, false, {})`. The checks of callers that leave the bus aren't
  cancelled: they just finish.
- **`CancelCheckAuthorization`**: fails (`Failed`, "No such cancellation_id …") for an ID the
  sender has no check under; otherwise the check fails with `Cancelled`, and its agent, if it
  asked one, gets `CancelAuthentication`.
- **`RegisterAuthenticationAgent`**, **`…WithOptions`**: the subject must be a `unix-process` or a
  `unix-session`; its uid must be the caller's, and match, unless the caller is root; for a
  session, it must be the caller's own session (a caller whose process has gone has none); the
  object path must be valid; there can't already be an agent for
  that subject. The only option is `fallback` (boolean). The agent's proxy is built once, here.
  Emits `Changed`.
- **`UnregisterAuthenticationAgent`**: the same subject checks; the agent must exist, and its
  sender and object path must match. Its authentications are cancelled. Emits `Changed`.
- **`AuthenticationAgentResponse`**, **`…2`**, **`…3`**: the caller must be root ("Only uid 0 may
  invoke this method. This incident has been logged."); the cookie must belong to an
  authentication in progress whose agent's registration hasn't gone ("No session for cookie");
  the uid (`…2`), or the subject's uid (`…3`:
  a `unix-process` subject, the agent's process, by its pidfd or by its pid and start time, which
  must resolve, and whose uid is the one the root helper passes), must be that of the agent's user
  (`…` checks no uid); the identity must be one of those offered ("The authenticated identity is
  wrong"). The authentication is then marked as successful.
- **`EnumerateActions`**: polkit's `org.freedesktop.policykit.exec` alone, described as polkit's
  `.policy` file does, with `auth_admin` throughout: pkexec takes an empty list for a failure.
- **Temporary authorizations**: none to enumerate; revoking succeeds.
- **Properties**: `BackendName` is `allowd`, `BackendVersion` the crate's version,
  `BackendFeatures` 0.
- **`Changed`**: emitted without arguments, as polkit's interface describes it, when an agent
  registers, unregisters or leaves the bus. polkitd adds a `q`, which libpolkit reads from 125 on
  to tell a change of sessions from other changes; without it, libpolkit takes the signal for the
  latter. A registration or unregistration that is made stands, even if `Changed` can't be sent.
- **Agents leaving the bus**: their registrations go, and their authentications end as failed.
- **Registrations that go**, as an agent unregisters, leaves the bus or is withdrawn because its
  caller left while it registered: responses for the agent's authentications get "No session for
  cookie" from then on, and the checks come out unauthorized, even for a response that was taken
  before the registration went.

### Allocations

- Method arguments borrow from the message: `Subject<'_>`, `Identity<'_>`, `&str`, and
  `HashMap<&str, &str>` for details, which allocates only when the caller passes some.
- Replies are built from borrowed or static data, but for the details of results for subjects
  that have to authenticate: the check's, owned, and `polkit.result`.
- `/proc` files are read into stack buffers; cookies are fixed-size arrays.
- State that outlives a call is owned: agent registrations, cancellation IDs, the authentications
  in progress.
- zbus allocates for messages, property values and the calls allowd makes; that's out of allowd's
  hands.

### Tests

- Unit tests for the parsers of `/proc`, the decision of who may check for whom, the rules and
  the userdb client against fake userdbs (zlink services on sockets of their own), cookies,
  message expansion, and the process of a bus name's credentials, with a `ProcessFD` and with a
  `ProcessID` alone (a test machine's bus gives one or the other).
- End-to-end tests on the session bus, which they expect to be there, and which the tests running
  in parallel share, so nothing in them owns a well-known name. Each test has its own
  connections to it:
  - the authority's, reached at its unique name, which forgets the agents that leave;
  - a fake logind's, whose unique name the authority is given as logind's;
  - a fake userdb's socket, which the authority is given as userdb's, and whose administrators'
    group has no members, so that root alone is an administrator;
  - the test's own, with zbus_polkit's `AuthorityProxy` and `Agent`.
- The authority trusts the test's own uid as root, or no uid at all, for the checks that non-root
  callers fail. The test process plays every caller (the checker, the agents and the helper), so
  the bus reports its uid and process for all of them. Other users come from the fake logind,
  which puts the test process in a session of the test's user, and has a session of another user
  (uid 4242). With the test's uid trusted as root, a round trip checks the test's own process with
  `ALWAYS_CHECK`, as root would otherwise be authorized outright.
- Covered: the properties; `EnumerateActions`; root subjects; challenges without interaction or
  agent; the round trip through a session agent and a process agent, with each response method;
  dismissal; cancellation, including a reused cancellation ID; responses from non-root callers,
  with unknown cookies, wrong uids or identities; registration and unregistration rules; agents
  that leave the bus, while the others stay; `Changed`.
- CI's `test` and `msrv` jobs install `dbus` and run the tests under `dbus-run-session`, as zbus's
  CI does, with a configuration of allowd's own (`.github/dbus-session.conf`): a session bus that
  lets anyone own and call anything, and activates no services.

### The demo

A "Trying it out" section in the README, for test machines only: build, install the binary where
the `polkitd` user can run it, stop polkit, run `sudo -u polkitd allowd --replace`, then `pkexec
id`. Stopping polkit first leaves the name without an owner, which agents take as their cue to
register with the new one. polkitd comes back through D-Bus activation once allowd exits. Before
the pull request says that this works, the demo is run once, on a machine and at a time Zeeshan
picks.

### Security-critical code

Written by Claude in commits of their own, and listed in the pull request for human review:

- the resolution of subjects and callers (`/proc`, pidfds, bus credentials, logind);
- the check of who may check on behalf of whom;
- the registration rules for agents;
- the validation of responses (root caller, cookie, uid, identity);
- cookie generation;
- the uid allowd trusts as root, which only tests set to anything but 0;
- the bus name allowd reaches logind at, which only tests set to anything but
  `org.freedesktop.login1`;
- the lookup of the administrators, and the socket allowd reaches userdb at, which only tests set
  to anything but `/run/systemd/userdb/io.systemd.Multiplexer`.

## Left to the builder

- Module and type names, and how the state is split.
- The generic message when the caller passes none, and how `$(key)` expansion handles unknown
  keys.
- How the cancellation of a check is wired (a waker, as zbus_polkit's agent does, is enough; no
  new tokio features are needed).
- The size and encoding of cookies, and how a pidfd's process is checked to be alive with std
  alone.
