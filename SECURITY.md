# Reporting a vulnerability

A flaw in Sablier is reported in private, through GitHub's advisory form for
this repository:
[github.com/mesa-black/sablier/security/advisories/new](https://github.com/mesa-black/sablier/security/advisories/new),
or the **Security** tab, "Report a vulnerability". Only we see the report. Write
in English, French or Spanish.

Say what happens, how to reproduce it, and what an attacker could read, change
or reach. We answer within seven days, say what we fix and when, and credit you
if you wish.

## Supported versions

The latest release, **0.18.1**. A fix ships in the next release, and older
releases are not patched: the [CHANGELOG](CHANGELOG.md) says what each one
changed, so moving to the latest is a step you can review.

## What counts

Sablier reads repositories that may not be yours and files that came from
anywhere, so most of what matters is what a hostile input can make it do.

- A way for a scanned repository, a declaration, a CBOM given to `judge`, an
  advisory file, a `.sig`, a `.tsr` or an `.ots` to make Sablier run a command,
  write outside the paths it was given, or reach an address of the attacker's
  choosing. A proof file in particular may only send `verify` to the calendars
  listed in [docs/network.md](docs/network.md).
- A way to make it reach the network in a way that page does not list, or at
  all under `--airgap` / `SABLIER_AIRGAP=1`.
- A way to make `verify` accept what it should refuse: a signature over other
  findings, a key other than the one declared, a timestamp token for another
  digest, or a Bitcoin anchoring against a header that is not in the chain.
- A report, audit document or worksheet built from hostile content that runs a
  script or loads anything when it is opened.
- A way into the interview server started by `serve`: reaching it from another
  machine without the token, or reading or writing files outside its session.

## What does not

A missed finding or a false positive is a bug in a detector, not a
vulnerability: it goes to the public issue tracker, where the templates ask for
what is needed. The verdicts and the lifetimes are judgements the documentation
argues for; disagreeing with one is an issue too.

Some limits are stated rather than hidden, and are not flaws: a timestamp token
is signed with RSA or ECDSA (see [docs/signing.md](docs/signing.md)), a probe
reads what a server negotiates from where it runs, and `scan` connects to the
hosts a declaration names in `probe` unless `--no-probe` or `--airgap` is given.
A flaw in Trivy, which `advisories` runs in a container, belongs to its own
maintainers; tell us if the way we run it exposes more than the documentation
says.

Please stay on your own repositories and your own hosts: no probing of servers
that are not yours.
