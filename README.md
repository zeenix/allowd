<p align="center">
  <a href="https://github.com/trifectatechfoundation/allowd/actions/workflows/ci.yml">
    <img alt="Build Status"
      src="https://github.com/trifectatechfoundation/allowd/actions/workflows/ci.yml/badge.svg">
  </a>
</p>

<h1 align="center">allowd</h1>

An authorization daemon for Linux, written in Rust, that serves the D-Bus interfaces of [polkit].
allowd (always lowercase, pronounced "allow-d") aims to replace polkit's daemon without its
JavaScript engine, with policy rules that are simpler to write and to evaluate.

## Status

allowd is in early development. It serves polkit's Authority interface, with hard-coded rules in
place of polkit's, which is enough to try `pkexec` with it on a test machine (see
[Trying it out](#trying-it-out)).

## The plan

- Serve the D-Bus interfaces of polkit, both the one for the programs that need authorization and
  the one for authentication agents, so that allowd works with the existing clients of polkit.
- Replace polkit's JavaScript rules with a simpler, declarative format, designed from an analysis
  of existing rules, and evaluate requests against it.
- Study how existing rules could be migrated to the new format automatically.

## Building

```bash
cargo build --release
```

## Trying it out

**Only on a test machine.** While allowd runs, it is the system's authority: it applies hard-coded
rules, and knows of no actions but pkexec's own, `org.freedesktop.policykit.exec`. Root is
authorized; everyone else has to authenticate as an administrator, as polkit's default rules have
it: as a member of the `wheel` group, or of the `sudo` group where there's no `wheel` group, or as
root where the group has no members. allowd looks users and groups up through systemd-userdbd,
which Fedora runs, while Debian and Ubuntu have it in a package of its own, `systemd-userdbd`.
Without it, root alone is an administrator.

allowd works with polkit's setuid `polkit-agent-helper-1`. zbus rejects any call to allowd that
sends a subject's pidfd as a handle without attaching the file descriptor, as libpolkit does for
every subject made from a pidfd. The socket-activated helper of polkit 127 and 128 sends its
response that way, so authentication fails with it. Agents use that helper while its socket is
active, so check whether it is:

```bash
systemctl is-active polkit-agent-helper.socket
```

If it isn't, agents use the setuid helper, and you can go on. If it is, check that the setuid
helper is installed too: `ls -l` its path (typically `/usr/lib/polkit-1/polkit-agent-helper-1`)
must show an `s` in the owner's permissions. If it is, make agents use it for the demo, and start
the socket again afterwards:

```bash
sudo systemctl stop polkit-agent-helper.socket
# ... the demo ...
sudo systemctl start polkit-agent-helper.socket
```

If there's no setuid helper, the demo has to wait for polkit's fix of what the helper sends
([pull request 662][polkit-662]). Don't stop the socket then: authentication would stop working
altogether.

Build allowd and install it where the `polkitd` user can run it, as the system bus only lets that
user own `org.freedesktop.PolicyKit1`:

```bash
cargo build --release
sudo install -D -m 755 target/release/allowd /usr/local/libexec/allowd
sudo systemctl stop polkit
sudo -u polkitd /usr/local/libexec/allowd --replace
```

Authentication agents register with a new authority only once its name has been without an owner,
which stopping polkit first sees to: a desktop's agent then registers with allowd as it starts.
`--replace` takes the name over from polkitd, which makes polkitd exit, should D-Bus activation have
started it again in between; the desktop's agent then doesn't register with allowd, and pkexec
asks on the terminal itself, as over SSH. Without `--replace`, allowd exits with an error if the
name is taken. Then, in another terminal:

```bash
pkexec id
```

From a terminal in a desktop session, the desktop's authentication agent asks for the password.
Over SSH, there's no such agent, so pkexec asks on the terminal itself. Either way, it runs `id` as
root once you've authenticated. The hard-coded rules apply to pkexec's own action like to any
other. Interrupting pkexec while a desktop agent's dialog is up leaves the dialog up.

Stop allowd with Ctrl+C. polkitd stays down until something next asks for
`org.freedesktop.PolicyKit1`, which D-Bus activation then starts it for. To check, or to bring it
back right away:

```bash
systemctl status polkit
sudo systemctl start polkit
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). You can also reach us in the
[#allowd:matrix.org](https://matrix.to/#/#allowd:matrix.org) Matrix room.

## Use of generative AI

Some of the contributors to allowd use LLM-based assistants, for writing code and for reviewing
changes, and disclose it in the commits that an LLM helped with. Our
[policy on the use of generative AI](AI_POLICY.md) has the details, and builds on version 1.1 of
[NLnet's policy][nlnet-policy].

## License

[GNU General Public License, version 2 or later](LICENSE) (`GPL-2.0-or-later`).

## Funding

allowd is developed by the [Trifecta Tech Foundation] and Zeeshan Ali Khan.

This project was funded through the [NGI0 Commons Fund], a fund established by [NLnet] with
financial support from the European Commission's [Next Generation Internet] programme, under the
aegis of DG Communications Networks, Content and Technology under grant agreement No 101135429.
Additional funding is made available by the Swiss State Secretariat for Education, Research and
Innovation (SERI).

[polkit]: https://github.com/polkit-org/polkit
[polkit-662]: https://github.com/polkit-org/polkit/pull/662
[nlnet-policy]: https://nlnet.nl/foundation/policies/generativeAI/1.1/
[Trifecta Tech Foundation]: https://trifectatech.org/
[NGI0 Commons Fund]: https://nlnet.nl/commonsfund/
[NLnet]: https://nlnet.nl/project/allowd/
[Next Generation Internet]: https://ngi.eu/
