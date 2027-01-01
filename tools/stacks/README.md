# Black-box stacks

Other WebRTC stacks that the tests tagged `stacks` (`src/test/java/com/github/auties00/parley/stacks`) run against
Parley as black boxes, each at the version `oracles.tsv` pins:

- coturn, the TURN server for Parley's TURN client (`CoturnTurnClientTest`) and for a relayed connection to pion;
- pion (pion/webrtc with pion/ice, pion/dtls and pion/sctp), driven by `pion/` (`PionInteropTest`), and its bare
  pion/sctp association with pion/datachannel over UDP, without ICE or DTLS (`PionSctpInteropTest`);
- aiortc, with its own ICE (aioice), DTLS (pyOpenSSL) and SCTP, driven by `aiortc/driver.py` (`AiortcInteropTest`);
- libdatachannel, with libjuice, OpenSSL and usrsctp, Firefox's SCTP engine, driven by `libdatachannel/`
  (`LibdatachannelInteropTest`).

Every check takes its right answer from outside Parley: what the other stack reports it decoded or received, what it
was asked to send, what coturn relayed, refused or counted, what went over the wire (read by the test's own RFC 8489
reading, never Parley's codec), or an RFC rule applied to the other stack's description. Each check keeps a case
ledger (planned, run, passed, failed, skipped, rejected; `target/harness/stacks-*.tsv`) and a table of what it
compared with which judge (`target/harness/stacks-*-comparisons.tsv`), both written from what ran.

## Running

The CI job `stacks` of `.github/workflows/ci.yml` installs everything with `install.sh` and runs the tests with
`-Dparley.interop.required=true`, which turns a missing stack, or one that reports another version than the pinned
one, into a failure. Everywhere else the tests skip themselves, by name and with the reason.

To run them on a Linux x86-64 machine:

```text
bash tools/stacks/install.sh ~/.parley-stacks          # prints the four variables below
export PARLEY_STACKS_COTURN=~/.parley-stacks/bin/turnserver
export PARLEY_STACKS_PION=~/.parley-stacks/bin/parley-pion
export PARLEY_STACKS_AIORTC=~/.parley-stacks/bin/parley-aiortc
export PARLEY_STACKS_LIBDATACHANNEL=~/.parley-stacks/bin/parley-libdatachannel
mvn test -Dgroups=stacks
```

Each variable has a system property of the same name in lower case with dots (`-Dparley.stacks.pion=...`), and a
stack is also found as `turnserver`, `parley-pion`, `parley-aiortc` or `parley-libdatachannel` on the `PATH`. One
stack can be installed alone: `install.sh <prefix> pion`.

## Pins

`oracles.tsv` names every tool, its version and how it is pinned: a sha256 for each download, a commit for the
libdatachannel checkout (whose submodules are the commits that commit records), `pion/go.mod` and `pion/go.sum` for
the Go modules (verified against the checksum database), and `aiortc/requirements.txt` for the Python packages, with
the sha256 of every file of each pinned release. `aiortc/lock.py` writes `requirements.txt` from the pins of
`oracles.tsv`, and `aiortc/lock.py --verify` checks it. The drivers report the versions they were built with on their
first line, which `install.sh` and the tests compare with the table.

## Driver protocol

A driver reads commands on standard input and writes events on standard output, one per line; standard error is its
log, which the tests keep under `target/stacks/`, beside a transcript (`<log>.events`) of every line the driver wrote
and every command it was sent, each with the milliseconds since it started. The pion driver logs every pion scope
(ICE, DTLS, SCTP, data channels) at info level at least; pion/logging's own `PION_LOG_DEBUG` and `PION_LOG_TRACE`
(a comma-separated list of scopes, or `all`) raise it. A line is a verb and `key=value` fields. Text values (labels,
protocols, descriptions, error messages) are Base64 of their UTF-8 bytes, message data is Base64, flags are `0` or
`1`, and an absent number is `-`.

| Command | Fields | Answer |
|---|---|---|
| `channel` | `label`, `ordered`, `maxRetransmits`, `maxPacketLifeTime`, `protocol`, `negotiated`, `sid`; `priority` (SCTP mode) | `created label sid` |
| `offer` | | `offer sdp`, with every candidate |
| `answer` | `sdp` (the offer) | `answer sdp`, with every candidate |
| `accept` | `sdp` (the answer) | `accepted` |
| `send` | `label`, `kind` (`text` or `binary`), `data` | `sent label` |
| `close` | `label` | `closing label` |
| `stats` | | `stats iceRole`, and `local`, `remote` (`type,protocol,tcptype,address,port`) where the stack reports its pair |
| `quit` | | the driver exits |

| Event | Fields |
|---|---|
| `ready` | `stack`, `version` and the other library versions; `port` (SCTP mode) |
| `state` | `pc` (the connection state), `ice`, or `sctp=established` (SCTP mode) |
| `datachannel` | a channel the peer opened: `label`, `sid`, `ordered`, `maxRetransmits`, `maxPacketLifeTime`, `protocol`, `negotiated`; `priority`, `type` (SCTP mode, as decoded from `DATA_CHANNEL_OPEN`) |
| `open` | `label`, `sid` |
| `message` | `label`, `kind`, `len`, `sha256` (hexadecimal), and `data` up to 4096 bytes |
| `closed` | `label` |
| `error` | `message`; the command that caused it has no answer |

pion's driver takes `-lite` (ICE-lite), `-tcp` (TCP candidates only; pion then connects actively to the peer's passive
candidates), `-tcp-passive -tcp-address <address>` (passive TCP candidates on a listener) and `-loopback`; with
`-mode sctp -remote <host:port> -role client|server` it runs the bare association instead, `client` sending the INIT
and opening even stream ids.
