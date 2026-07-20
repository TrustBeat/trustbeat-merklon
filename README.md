# trustbeat-merklon — anchor merklon checkpoints to TrustBeat

[![Maven Central](https://img.shields.io/maven-central/v/eu.trustbeat/trustbeat-merklon)](https://central.sonatype.com/artifact/eu.trustbeat/trustbeat-merklon)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Connects a [merklon](https://github.com/TrustBeat/merklon) transparency log running in
**your** infrastructure to TrustBeat's qualified timestamping batcher. Every 10 minutes
your log's signed checkpoint is anchored into a Merkle batch whose root carries an
eIDAS-qualified RFC 3161 timestamp — giving every entry in your log a provable
existence time, with an offline-verifiable evidence archive that stays on your side.

**What leaves your network:** a single SHA-256 hash of the checkpoint note (32 bytes)
per cycle, over outbound HTTPS. No log entries, no content, no inbound access.

Requires JDK 17+.

## Two ways to run it

### 1. Standalone agent (you run the merklon log server)

Build the self-contained jar and run it next to your log:

```bash
mvn package    # → target/trustbeat-merklon-<version>-agent.jar

export TRUSTBEAT_API_KEY=tb_live_...
export MERKLON_URL=http://localhost:8080
export MERKLON_LOG_PUBKEY=<64-hex Ed25519 key printed by the log at startup>
java -jar target/trustbeat-merklon-<version>-agent.jar
```

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `TRUSTBEAT_API_KEY` | yes | — | TrustBeat account API key |
| `MERKLON_URL` | yes | — | base URL of your log server |
| `MERKLON_LOG_PUBKEY` | yes | — | the log's Ed25519 public key (hex) |
| `TRUSTBEAT_BASE_URL` | no | production API | override for dev/self-hosted |
| `ANCHOR_INTERVAL_MINUTES` | no | `10` | cycle cadence (matches the batcher) |
| `EVIDENCE_DIR` | no | `./merklon-evidence` | evidence archive + state location |

### 2. Embedded library (your service embeds merklon-core)

```xml
<dependency>
  <groupId>eu.trustbeat</groupId>
  <artifactId>trustbeat-merklon</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
MerklonAnchor anchor = new MerklonAnchor.Builder()
    .trustbeat(new TrustBeat.Builder().apiKey(System.getenv("TRUSTBEAT_API_KEY")).build())
    .logPublicKeyHex(logPublicKeyHex)
    .evidenceDir(Path.of("merklon-evidence"))
    .build();

// wherever your service publishes a new checkpoint note:
MerklonAnchor.Result r = anchor.anchorCheckpoint(noteText);
if (r.status() == MerklonAnchor.Status.SUBMITTED) {
    AnchorProof proof = anchor.awaitProof(r);   // or collectProof(r) from a periodic task
}
```

## What each cycle does

1. **Verify** the checkpoint note's Ed25519 signature against your log's pinned key.
2. **Watch** for split views: if the log ever shrinks or rewrites a size it already
   published, the connector refuses to anchor and (in the agent) logs a `CRITICAL`
   line containing `SPLIT VIEW` — alert on that marker.
3. **Skip** unchanged checkpoints — an idle log spends no credits.
4. **Anchor** `SHA-256(note)` via `POST /v1/anchor` (client_ref `origin@treeSize`).
5. **Archive** evidence under `EVIDENCE_DIR/<origin>/`:
   `<treeSize>-<root12>.note` (the exact signed note) and, once the batch closes,
   `<treeSize>-<root12>.proof.json` (Merkle path + qualified timestamp token).
   The proof is verified locally before archiving.

The evidence chain verifies offline, independent of TrustBeat:
`SHA-256(note) → Merkle path → batch root → qualified RFC 3161 token`, and the note
itself commits (via the log's own Merkle root) to every entry in the log at that
moment.

## Trying it locally

Start a dev merklon log (`sbt "server/runMain merklon.server.Main"` in the merklon
repo prints its public key), append an entry, and run the agent against it with
`TRUSTBEAT_BASE_URL` pointed at a dev TrustBeat instance.

## Notes and limitations (v0.1)

- The append-only watch is a monotonicity check on `(treeSize, rootHash)`; full RFC 9162
  consistency-proof verification against the log's proof endpoint is a planned upgrade.
- If the agent restarts between submission and batch close, the pending proof is not
  fetched automatically; it remains retrievable via the portal or API by
  `client_ref` (`origin@treeSize`). Re-submission is prevented by the state file.
- One agent instance per evidence directory (state file is not multi-process safe).

## Tests

```bash
mvn test
```

Unit tests cover signature rejection, split-view detection, skip-unchanged, and
evidence archiving, using genuinely signed notes (JDK Ed25519) verified through the
real merklon facade — no network needed.

## License

MIT © [Trustbeat s.r.o.](https://trustbeat.eu) — see [LICENSE](LICENSE).
