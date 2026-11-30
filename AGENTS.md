# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

Follow [`CONTRIBUTING.md`](CONTRIBUTING.md) for the contribution conventions, and
[`AI_POLICY.md`](AI_POLICY.md) for the rules on the use of AI, which apply to agents as much as to
the humans they work for. Above all:

- **Never write code for `polkit-agent-helper`**: the AI policy rules it out.
- **Keep commit messages concise**: a precise summary line and, where it isn't obvious, a short
  body on what changed and why. The human author rewords most of them, so leave out long
  explanations, and lists of the files or items that changed.
- **Commit messages follow the Conventional Commits**, with the description in lowercase, as
  `CONTRIBUTING.md` describes. Use `chore` for AI-workflow artifacts, such as design docs and
  implementation plans, and `feat(internal)` for features that users don't see, such as a module
  that other modules build on, which keeps both out of the changelog.
- **Make changes to the security-critical parts (see [below](#project-overview)) in commits of
  their own**, and list those commits in the pull request's description, for a human to review.
- **Disclose the AI's help in every commit**, with these trailers and no `Co-Authored-By`:

  ```
  Assisted-by: <model name> (<model ID>)
  Claude-Session: <link to the session>
  ```

  For example, `Assisted-by: Claude Opus 5.5 (claude-opus-5-5)`. Use the tool's own trailer for
  the session link if it isn't Claude Code. Pull request descriptions link to the session as well.
  The project's funder, NLnet, requires the sessions to be publicly visible.

## Project overview

allowd is an authorization daemon for Linux, a reimplementation of [polkit] in Rust. It's to serve
polkit's D-Bus interfaces, so that it works with polkit's existing clients and authentication
agents, but evaluate requests against declarative rules, rather than polkit's JavaScript ones.
allowd is never capitalized.

The crate is a single binary, `allowd` (`src/main.rs`), for now; polkit's helper binaries will
follow. It runs on [tokio], and talks D-Bus through [zbus], with its tokio backend.

The modules:

- `authority`: the `org.freedesktop.PolicyKit1.Authority` interface, with `agents` (registered
  authentication agents), `authentication` (authenticating through them) and `cancellations`
  (checks that can be cancelled).
- `subject`: resolves callers and subjects to users and processes.
- `proc`: reads `/proc`.
- `logind`: a minimal client of logind.
- `userdb`: a minimal client of userdb, systemd's user and group database, over Varlink.
- `rules`: the hard-coded rules that decide whether a subject is authorized.
- `cookie`: the cookies of authentications.

The tests run on the session bus, share it with each other and own no well-known names: they reach
the authority and a fake logind at their unique names, and fake userdbs at sockets of their own.
`src/tests` holds the end-to-end tests, their shared setup and the fakes; the modules have tests
of their own too.

Take care when changing the security-critical parts: the resolution of subjects and callers
(`/proc`, pidfds, bus credentials, logind), the rule on who may check on behalf of whom, the
registration of agents, the validation of agents' responses, cookies, the lookup of the
administrators, and the uid that allowd trusts as root, the bus name that it reaches logind at and
the socket that it reaches userdb at (the `root`, `logind` and `userdb` of `Authority::new`, which
only tests set to anything but 0, `org.freedesktop.login1` and
`/run/systemd/userdb/io.systemd.Multiplexer`).

[polkit]: https://github.com/polkit-org/polkit
[tokio]: https://tokio.rs
[zbus]: https://github.com/z-galaxy/zbus

## Development commands

```bash
# Build
cargo build
cargo build --release

# Test (needs a D-Bus session bus; `dbus-run-session -- cargo test` starts one where there's none)
cargo test

# Format (nightly rustfmt) and lint
cargo +nightly fmt --all
cargo clippy --all-targets -- -D warnings
```
