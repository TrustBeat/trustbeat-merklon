package eu.trustbeat.merklon;

import eu.trustbeat.sdk.AnchorProof;
import eu.trustbeat.sdk.TrustBeat;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Standalone anchoring agent for a merklon log server running inside the customer's
 * network. Runs next to the log (sidecar, systemd unit, container); makes outbound
 * HTTPS calls only. Each cycle it collects any proofs whose batch has closed, then
 * fetches the log's current checkpoint and anchors it if it is new.
 *
 * Configuration (environment variables):
 * <pre>
 *   TRUSTBEAT_API_KEY        required   TrustBeat account API key
 *   MERKLON_URL              required   base URL of the log server, e.g. http://localhost:8080
 *   MERKLON_LOG_PUBKEY       required   the log's Ed25519 public key, 64 hex chars
 *   TRUSTBEAT_BASE_URL       optional   override the API base (dev/self-hosted)
 *   ANCHOR_INTERVAL_MINUTES  optional   cycle cadence; default 10 (matches the batcher)
 *   EVIDENCE_DIR             optional   evidence archive location; default ./merklon-evidence
 * </pre>
 *
 * Run: {@code java -jar trustbeat-merklon-<version>-agent.jar}
 *
 * A split view (the log shrinking or rewriting published history) is logged at
 * CRITICAL and the offending checkpoint is NOT anchored; the agent keeps running so
 * the alert keeps firing. Wire log monitoring to the "SPLIT VIEW" marker.
 */
public final class AnchorAgent {

    private final MerklonAnchor anchor;
    private final HttpCheckpointSource source;
    private final List<MerklonAnchor.Result> pending = new ArrayList<>();

    AnchorAgent(MerklonAnchor anchor, HttpCheckpointSource source) {
        this.anchor = anchor;
        this.source = source;
    }

    public static void main(String[] args) {
        String apiKey  = requireEnv("TRUSTBEAT_API_KEY");
        String logUrl  = requireEnv("MERKLON_URL");
        String pubkey  = requireEnv("MERKLON_LOG_PUBKEY");
        String baseUrl = System.getenv("TRUSTBEAT_BASE_URL");
        long intervalMinutes = Optional.ofNullable(System.getenv("ANCHOR_INTERVAL_MINUTES"))
            .map(Long::parseLong).orElse(10L);
        Path evidenceDir = Path.of(Optional.ofNullable(System.getenv("EVIDENCE_DIR"))
            .orElse("merklon-evidence"));

        TrustBeat.Builder tb = new TrustBeat.Builder().apiKey(apiKey);
        if (baseUrl != null) tb.baseUrl(baseUrl);

        MerklonAnchor merklonAnchor = new MerklonAnchor.Builder()
            .trustbeat(tb.build())
            .logPublicKeyHex(pubkey)
            .evidenceDir(evidenceDir)
            .build();

        AnchorAgent agent = new AnchorAgent(merklonAnchor, new HttpCheckpointSource(logUrl));
        log("INFO", "agent starting: log=" + logUrl + " interval=" + intervalMinutes
            + "m evidence=" + evidenceDir.toAbsolutePath());

        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
        scheduler.scheduleWithFixedDelay(agent::cycle, 0, intervalMinutes, TimeUnit.MINUTES);
    }

    /** One agent cycle; never throws (errors are logged and retried next cycle). */
    void cycle() {
        collectPendingProofs();
        anchorCurrentCheckpoint();
    }

    private void collectPendingProofs() {
        Iterator<MerklonAnchor.Result> it = pending.iterator();
        while (it.hasNext()) {
            MerklonAnchor.Result r = it.next();
            try {
                AnchorProof proof = anchor.collectProof(r);
                if (proof != null) {
                    it.remove();
                    log("INFO", "proof archived: " + r.origin() + "@" + r.treeSize()
                        + " anchor=" + proof.getId() + " batch=" + proof.getBatchId()
                        + " anchored_at=" + proof.getAnchoredAt()
                        + " file=" + anchor.evidenceProofFile(r));
                }
            } catch (SecurityException e) {
                it.remove(); // a bad proof will not become good by retrying
                log("ERROR", "proof rejected for " + r.origin() + "@" + r.treeSize() + ": " + e.getMessage());
            } catch (Exception e) {
                log("WARNING", "proof fetch failed for " + r.origin() + "@" + r.treeSize()
                    + " (will retry): " + e.getMessage());
            }
        }
    }

    private void anchorCurrentCheckpoint() {
        try {
            Optional<String> note = source.fetch();
            if (note.isEmpty()) {
                log("INFO", "log has no checkpoint yet; nothing to anchor");
                return;
            }
            MerklonAnchor.Result r = anchor.anchorCheckpoint(note.get());
            switch (r.status()) {
                case SUBMITTED -> {
                    pending.add(r);
                    log("INFO", "checkpoint submitted: " + r.origin() + "@" + r.treeSize()
                        + " root=" + r.rootHex() + " anchor=" + r.anchorId());
                }
                case ALREADY_ANCHORED ->
                    log("INFO", "checkpoint unchanged (" + r.origin() + "@" + r.treeSize() + "); skipping");
            }
        } catch (SplitViewException e) {
            log("CRITICAL", "SPLIT VIEW detected — log integrity violation, NOT anchoring: " + e.getMessage());
        } catch (Exception e) {
            log("WARNING", "anchor cycle failed (will retry): " + e.getMessage());
        }
    }

    private static String requireEnv(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) {
            log("ERROR", "missing required environment variable " + name);
            System.exit(2);
        }
        return v;
    }

    private static void log(String level, String message) {
        System.out.println(Instant.now() + " " + level + " " + message);
    }
}
