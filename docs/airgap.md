# Running on a closed network

Everything on this page is checkable with the commands given beside it. That is
the point: a security questionnaire answered with assurances is answered twice,
the second time by whoever did not believe the first.

## What this tool can send, in full

Eight places in the source can open a socket, make a request or start a
container. There is no ninth — the list was produced by reading every call that
could, not by remembering, and redone when the mail policy and the anchoring were
added (last on 2026-12-09). [network.md](network.md) gives each one in full:
the exact requests, the hosts, and when they happen.

| what | when | what leaves the machine |
|---|---|---|
| TLS probe | `probe`, and `scan` when the declaration names a host | a DNS lookup, then TLS handshakes (one per protocol version) to the host **you declared**, nothing else |
| SSH probe | the same, for an `ssh://` host | an SSH version exchange, no authentication attempt |
| mail policy | the same, for an `mx://` target | **DNS questions** about the domain (MX, the DMARC, MTA-STS and TLS-RPT TXT records, TLSA through the machine's resolver), and one HTTPS request for `https://mta-sts.<domain>/.well-known/mta-sts.txt` when the domain announces a policy |
| advisory collection | `advisories` | a container image pull, then Trivy's own traffic: its database, and Maven Central for a Maven project |
| timestamp | `scan` or `seal` with `--timestamp=<url>` | **a SHA-256 digest**, to the authority you named |
| anchoring | `--anchor=…` on `scan` or `seal`, `anchor <file>`, and `verify` or `anchor` completing a pending proof | **a SHA-256 hash of the digest and a random nonce**, to the OpenTimestamps calendars named (or the public ones); later, a request for that same hash |
| block headers | `verify` and `anchor`, for a proof that reached a block | **a block height**, to blockstream.info and mempool.space — or to your own node, when `SABLIER_BITCOIN_RPC` names one |
| the interview server | `serve` | binds a local port; it listens, it does not call |

Nothing else from this tool. No telemetry, no update check, no error reporting,
no package manager: this project has no dependencies, which is why its
`composer.json` requires no package and why CI asserts `test ! -d vendor` on every
run. The Trivy container that `advisories` runs would check for its own updates and
send Aqua anonymous usage data if left alone; Sablier tells it not to, and
[network.md](network.md#advisories) says what it does fetch.

The timestamp line deserves its own sentence. What is sent is the digest of the
findings — thirty-two bytes — and never the document, the file names, or anything
a digest could be reversed into. That is the design of RFC 3161 and the reason
the flag exists: an authority can attest a date without being told what it dates.
The anchoring line sends even less: not the digest but the hash of the digest and
sixteen random bytes, so a calendar's logs cannot tie a published report to the
address that anchored it. And a block height is public knowledge; asking for one
says that somebody, somewhere, holds a proof anchored there.

## The switch

```sh
export SABLIER_AIRGAP=1        # for a whole site, set once
sablier scan . --airgap        # or per run
```

It **refuses**, it does not skip. A flag that quietly does less is a flag whose
absence nobody notices; a command that stops with a message is one somebody
reads.

```
✗ Refused in air-gapped mode: "advisories" needs the network.
  Drop --airgap if this machine is allowed out, or run that step from one that is
  and carry the file back.
```

Refused under the switch: `probe`, `advisories`, `--timestamp`, `--anchor`,
`anchor` on a file that has no proof yet, and every container — a container is a
pull. Skipped, and written into the blind spots: the hosts a declaration names
for `scan` to probe. Allowed: everything that only reads the files in front of
it, including an advisory file collected elsewhere and carried in. `verify` and
`anchor` on a proof are not refused: under the switch they skip completing a
pending proof and fetching block headers, and check what can be checked from
the files — see below.

Check it yourself, in four lines:

```sh
SABLIER_AIRGAP=1 sablier probe tls://example.org          # refuses
SABLIER_AIRGAP=1 sablier advisories .                      # refuses
SABLIER_AIRGAP=1 sablier scan . --sign=ephemeral \
  --timestamp=http://tsa.example.org                       # refuses
SABLIER_AIRGAP=1 sablier scan . --sign=ephemeral \
  --anchor=opentimestamps                                  # refuses
SABLIER_AIRGAP=1 sablier scan . --out=report.html          # works
```

The test suite checks all five on every commit, which is how `--timestamp` was
found missing from the list: it was written after the switch and nobody had
wired it in. `--anchor` was wired in the day it was written.

## What the report does when it is opened

A document produced here loads nothing. Measured on the three it can produce:

```
report.html    script src=0, link rel=0, img src=0, iframe=0, form=0, @import=0
audit.html     script src=0, link rel=0, img src=0, iframe=0, form=0, @import=0
incident.html  script src=0, link rel=0, img src=0, iframe=0, form=0, @import=0
```

The stylesheet is inside the file, the chart is inline SVG, the fonts are the
ones the reader already has. Opening one on a machine with no network produces
exactly what it produces anywhere else.

It does contain **hyperlinks** — six in the report, one in the audit document —
to the references it cites and to the issue tracker. A browser does not fetch
them to render the page; a reader who clicks one goes to the internet. That
distinction is the whole difference between a document that is self-contained and
one that merely looks it, so it is stated rather than rounded off.

Run the measurement yourself on any report:

```sh
grep -cE '<(script|link|iframe)[^>]+(src|href)=|@import' report.html   # expect 0
grep -coE '<a [^>]*href="https?://' report.html                        # the clickable ones
```

## Verifying a signed report with no network

Nothing in verification reaches out. The signature covers a digest of the
findings, the public key travels inside the `.sig`, and the key that is supposed
to have signed is named in the declaration — a file in your repository.

```sh
sablier verify report.html.sig --declare=sablier.json
```

On a closed site the usual shape is an ephemeral key: a pair made for one
document, used once, destroyed before the command returns. Then nothing on disk
proves who signed, and the fingerprint has to arrive by a channel that already
proves who is speaking — a phone call, a secure messenger, a sheet of paper
carried across the room:

```sh
sablier verify report.html.sig --fingerprint="B29F D9F9 B999 88DD 6A24 4C63 17D3 6354"
```

An attested date cannot be *obtained* on a closed network, and the report says so
rather than leaving a gap for the reader to discover. If a date has to be
opposable, the digest — and only the digest — can be carried out to a
timestamping authority by hand, and the token carried back.

A Bitcoin anchoring is different: it cannot be made here either, but once made it
can be **checked** here, completely. The proof is SHA-256 operations from the
digest to a block's merkle root, and the only outside fact it needs is that
block's 80-byte header — public, the same for everybody, and small enough to copy
by hand from any machine that is allowed out:

```sh
sablier verify report.html.sig --airgap --block-header=<160 hex characters>
sablier anchor report.html.ots --airgap --block-header=<160 hex characters>
```

The header is not believed because it was carried in: its proof of work is
checked against its own difficulty and against a floor taken from real blocks,
so a header typed wrong, or made up, is refused. A pending proof cannot be
completed offline — that needs the calendars — and `verify` says so rather than
failing: completing it is one more file to carry in.

## Getting the tool in, and knowing you got the right one

A closed site does not `git clone`. Every release carries an archive built from
its tag, and **two** digests in the notes, because they answer two different
questions. Here they are for v0.12.1, the release current when this page was
last revised; the version is an example, and the commands are the same for any
tag:

```
sablier-0.12.1.tar.gz
    sha256  2ea31360…  (the file we published)
    sha256  b42331c4…  (the tar, which reproduces anywhere)
```

The first checks that the file you were handed is the file we published. Run it
on the machine that will run the tool, with nothing but the digest you were given
through whatever channel you already trust:

```sh
openssl dgst -sha256 sablier-0.12.1.tar.gz
```

The second is the one that does not require trusting whoever handed the file
over, because anybody can rebuild it from the tag:

```sh
git clone https://github.com/mesa-black/sablier && cd sablier
git archive --format=tar --prefix=sablier-0.12.1/ v0.12.1 | openssl dgst -sha256
```

**Why the digest that reproduces is the tar's and not the archive's.** We had
claimed `gzip -n -9` was enough and published one digest. It is not, and the
claim was wrong: `-n` stops gzip writing the current time into the header, but it
does not make two deflate implementations agree. Measured on v0.9.0, the tag
where it was found —
Apple gzip 479 and GNU gzip 1.13 compress the identical tar to different bytes,
while `git archive` gave the same `3b733323…` under git 2.50.1 and git 2.47.3
alike. So `git archive` is the reproducible part and `gzip` is not, and the
sentence that can be defended is about the uncompressed stream.

`gzip -n` still matters for the file we serve: without it, two archives of the
same tree differ from each other — measured, with `-n` two runs a second apart
both gave `5fbd3a5c…`, without it `ddceae9d…` then `465632e8…`.

Note that this is **not** GitHub's "Source code (tar.gz)" link. Those bytes have
changed before, under everybody, when their compression changed. The file to
check is the one attached to the release, named above.

## What this does not claim

Classification applies to information, not to software. If this tool reads
classified source, **its report carries the classification of what it read**;
that is automatic and is not a property of the tool. No French certification —
CSPN, Critères Communs, qualification ANSSI — has been obtained or applied for,
and no page here implies otherwise.

What is offered instead is the thing those schemes eventually measure: no
dependency to audit, no network by default, a switch that refuses rather than
skips, source anybody can read in an afternoon, and every claim on this page
reduced to a command you can run before believing it.
