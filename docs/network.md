# What leaves your machine

*← back to the [README](../README.md)*

## By default, nothing

A scan reads files and writes a report. It opens no connection unless the
declaration names hosts to probe, and the report it writes loads nothing when it
is opened. Everything else on this page happens because a command or an option
asked for it, and each section says which one, what is sent, to whom and when.

The list was made by reading every call in `src/` and `bin/sablier` that can open
a socket, make an HTTP request or start a container, against release 0.18.1. The
switch that refuses all of it, and the reasons a closed site wants one, are in
[airgap.md](airgap.md).

| command or option | goes to | what it sends |
|---|---|---|
| `probe`, declared `probe` hosts | the hosts you named | protocol greetings and TLS or SSH handshakes |
| `mx://` targets | your DNS resolver, the domain's `mta-sts` web server | DNS questions about the domain, one HTTPS request |
| `--timestamp=<url>` | the authority you named | a SHA-256 digest and a nonce |
| `--anchor`, `anchor <file>` | OpenTimestamps calendars | a hash of the digest and a random nonce |
| `verify`, `anchor` on a proof | calendars, block explorers or your own node | a commitment, a block height |
| `advisories` | Docker Hub, Trivy's database registries, Maven Central | an image pull, database downloads, Trivy's own calls |
| `check-declaration <host>` | the host you named, your DNS resolver | two HTTPS requests for its declaration, one TXT question |
| `serve` | nobody | it listens; it does not call |

Sablier itself has no telemetry, no update check and no error reporting, and
fetches no dependency: `composer.json` requires PHP and three of its extensions,
nothing else. The one tool it borrows, Trivy in `advisories`, is a different
matter, said in its section below.

## Command by command

### `probe`, and the hosts a declaration names

`sablier probe <target>` connects to that target. `sablier scan` does the same
for each entry of the declaration's `probe` list, unless `--no-probe` or
`--airgap` is given.

For each host, after the usual DNS lookup of its name:

- **a TLS handshake**, with the host name as SNI, to read the protocol, the
  cipher, the certificate and its chain. The certificate is read, not trusted:
  nothing is verified and nothing is authenticated;
- **one more handshake per TLS version**, 1.0 to 1.3, to see which ones the
  server still accepts;
- **one handshake by the `openssl` binary** (`s_client`), when it is installed,
  because PHP does not expose the negotiated key exchange group.

For a service that upgrades in the clear, the protocol's own opening comes
first: `EHLO sablier.local` then `STARTTLS` for SMTP, `STARTTLS` for IMAP,
`STLS` for POP3, the SSL request of PostgreSQL and of MySQL, the StartTLS
extended request of LDAP. No credentials, no query, no message: the session ends
once the handshake has said what it had to say. The `openssl` handshake greets an
SMTP server with OpenSSL's own default name.

An `ssh://` host, or any target on port 22, gets a TCP connection, the line
`SSH-2.0-Sablier`, and is left once it has sent its banner and its list of
algorithms. No key is offered and no login is attempted, but the server's logs
will show the name.

### `mx://` targets

`mx://example.org` stands for every server that receives the domain's mail, so
it starts with questions about the domain before any connection. Through the
machine's resolver:

- the **MX** records of the domain, then each mail server is probed on port 25
  as above;
- the **TXT** record `_dmarc.<domain>`, and for each DMARC report address at
  another organisation, `<domain>._report._dmarc.<that domain>`, to see whether
  it accepts the reports;
- the **TXT** records `_mta-sts.<domain>` and `_smtp._tls.<domain>` (TLS-RPT);
- the **TLSA** record `_25._tcp.<mail server>` for each mail server. PHP cannot
  ask for this type, so the question is written by hand and sent over UDP port
  53, or TCP when the answer is truncated, to the first `nameserver` in
  `/etc/resolv.conf`, asking whether it validated DNSSEC.

When `_mta-sts` announces a policy, one HTTPS request follows:
`https://mta-sts.<domain>/.well-known/mta-sts.txt`, with the certificate checked,
no redirect followed and at most 64 KiB read, as RFC 8461 requires of any sender.

All of it is public data about the domain. What the resolver and the domain's
own DNS servers learn is that somebody at your address looked.

### `--timestamp=<url>`

On `scan`, `judge` and `seal`. **There is no default authority**: the option
does nothing without a URL, because who attests your dates is your choice, in a
jurisdiction you pick.

Each authority named receives one HTTP POST, `application/timestamp-query`: an
RFC 3161 request built by `openssl ts -query`, holding the **SHA-256 digest of
the findings**, a random nonce, and a request for the authority's certificate.
Never the report, a file name, or anything the digest could be reversed into.
An authority that already gave a token for this exact digest is not asked again,
because the earliest date is the one worth keeping.

### `--anchor`, and `anchor <file>`

On `scan`, `judge` and `seal`, `--anchor=opentimestamps` names the four public
calendars the official client uses:

- `https://a.pool.opentimestamps.org`
- `https://b.pool.opentimestamps.org`
- `https://a.pool.eternitywall.com`
- `https://ots.btc.catallaxy.com`

or the calendar URLs you list instead. `sablier anchor <file>` uses those four
when none is named, and anchors the SHA-256 digest of that file.

Each calendar receives one HTTP POST to `/digest` of **32 bytes: the SHA-256 of
the digest followed by 16 random bytes**. The digest itself is printed in a
report that may be public; sent bare, it would let a calendar's logs tie that
report to the address that submitted it. The request carries
`User-Agent: sablier/<version>`.

When a proof of the same digest already sits beside the report, nothing new is
submitted: the proof is completed instead, as in the next section.

### `verify` and `anchor`, on a proof

A proof that is still pending names the calendars that hold it. `verify` (when
an `.ots` sits beside the signature), `anchor <proof.ots>`, and a re-run of
`--anchor` over an existing proof each ask them for the rest: an HTTP GET of
`/timestamp/<commitment>`, where the commitment is the value that calendar was
given at submission, hashed further. It tells the calendar nothing it did not
already have.

The address comes from a file that may have come from anywhere, so it is only
followed over https, to a host under `calendar.opentimestamps.org`,
`calendar.eternitywall.com` or `calendar.catallaxy.com`, or to a calendar named
on the command line (`--calendar-url=` for `verify` and `anchor`). Any other
address is reported and not contacted.

A proof that reached a block is checked against that block's header. The header
is fetched, **for each block height in the proof**, from two explorers run by
different companies:

- `https://blockstream.info/api`: `/block-height/<height>`, then
  `/block/<hash>/header`;
- `https://mempool.space/api`: the same two requests;
- and, only when the two disagree, `/blocks/tip/height` from the first, to tell
  a recent block from a contradiction.

The requests carry `User-Agent: sablier`. What they reveal is a block height,
which is public; that somebody holds a proof anchored there is the only thing
learnt. A header given by hand with `--block-header=` is still compared with
the explorers when the network is allowed.

With `SABLIER_BITCOIN_RPC` set to a node of your own
(`http://user:password@host:8332`), the explorers are not asked: the node
receives `getblockhash` and `getblockheader`, with the credentials as an
`Authorization` header. Under `--airgap`, neither is asked, and only the headers
given by hand are used.

### `advisories`

`sablier advisories <path>` is the only command that starts a container, and the
only one that sends anything about your project's dependencies. It runs, through
`docker`:

```
aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
```

or the image named by `SABLIER_TRIVY_IMAGE`, with your project mounted read-only
and `~/.cache/trivy` as its cache. Then:

- **the image is pulled** from Docker Hub, the first time only;
- **Trivy downloads its vulnerability database** from
  `mirror.gcr.io/aquasec/trivy-db`, or `ghcr.io/aquasecurity/trivy-db` when the
  first does not answer, and again when the cached copy is out of date; a
  project that contains `.jar` files also gets the Java database, from
  `mirror.gcr.io/aquasec/trivy-java-db` or `ghcr.io/aquasecurity/trivy-java-db`;
- **for a Maven project**, Trivy fetches the `pom.xml` of dependencies and
  parents from Maven Central (`repo.maven.apache.org`) to resolve the tree,
  which sends their coordinates. The other ecosystems are matched against the
  downloaded database, inside the container;
- **nothing to `check.trivy.dev`**: left alone, Trivy asks it for version
  notices and Aqua collects anonymous usage data through it (an identifier, the
  operating system, the architecture, the command and its flags). Sablier runs
  it with `--skip-version-check` and `--disable-telemetry`, so neither happens.

Sablier does not pass `--offline-scan`: it would stop the Maven requests, at the
cost of resolving a Maven project's tree. A site that wants no request at all can
point `SABLIER_TRIVY_IMAGE` at a mirror of its own, or collect the file on a
machine allowed out and carry it in: `scan --advisories=<file>` reads it and
sends nothing.

### `serve`

The interview server listens on `127.0.0.1:8765` by default and calls nobody. It
asks the desktop to open the local address in your browser, and the pages it
serves load nothing from elsewhere. `--host`, `--expose` and `--public` widen
who can reach it, with a token in the address; each rescan it runs is made with
`--no-probe`.

## Turning it off

- `--airgap`, or `SABLIER_AIRGAP=1` for a whole site, refuses `probe`,
  `advisories`, `--timestamp`, `--anchor` and `anchor <file>`; skips the
  declared hosts of a scan and says so in the blind spots; and lets `verify` and
  `anchor` check a proof from the files alone. [airgap.md](airgap.md) has the
  messages and the commands to check it.
- `--no-probe` skips the declared hosts for one scan.
- `SABLIER_BITCOIN_RPC` replaces the explorers with your node, and
  `--block-header=` with a header you copied yourself.

The reports carry hyperlinks to the references they cite and to the issue
tracker. A browser does not follow them to render the page; a reader who clicks
one leaves.

## Checking this page

The suite fails the day a file outside the probe opens a socket:

```sh
grep -rlE "stream_socket_client|fsockopen|socket_create|curl_init" src/ bin/sablier
```

That grep does not see an HTTP request whose URL is a variable, so the two
places that make them are named here: `src/Timestamp.php` and
`src/Ots/Http.php`, both behind the options above. The only container is
started in `bin/sablier`, by `advisories`, through `src/Docker.php`. Where the
kernel allows it, the suite also runs a full scan with the network stack removed
(`unshare -rn`) and compares the report.
