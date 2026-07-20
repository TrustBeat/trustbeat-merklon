package eu.trustbeat.merklon;

import eu.trustbeat.sdk.AnchorJob;
import eu.trustbeat.sdk.AnchorProof;
import eu.trustbeat.sdk.TrustBeat;
import merklon.javadsl.CheckpointInfo;
import merklon.javadsl.Checkpoints;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Anchors merklon transparency-log checkpoints to TrustBeat's qualified timestamping
 * batcher. The customer-side half of the integration: nothing but a SHA-256 hash of
 * the signed checkpoint note ever leaves the customer's network.
 *
 * For each checkpoint it (1) verifies the log's Ed25519 signature on the note,
 * (2) checks the log only ever grew since the last anchored checkpoint (split-view /
 * rollback watch), (3) submits SHA-256(note) for anchoring, and (4) archives the note
 * and, once the 10-minute batch closes, the anchor proof — an offline-verifiable
 * evidence chain from the log's full contents to an eIDAS-qualified timestamp.
 *
 * Embedded use (your service produces checkpoints itself):
 * <pre>
 *   MerklonAnchor anchor = new MerklonAnchor.Builder()
 *       .trustbeat(new TrustBeat.Builder().apiKey(apiKey).build())
 *       .logPublicKeyHex(logPubkeyHex)
 *       .evidenceDir(Path.of("merklon-evidence"))
 *       .build();
 *
 *   MerklonAnchor.Result r = anchor.anchorCheckpoint(noteText);
 *   if (r.status() == MerklonAnchor.Status.SUBMITTED) {
 *       AnchorProof proof = anchor.awaitProof(r);   // blocks until the batch closes
 *   }
 * </pre>
 *
 * For a log running as a separate server, use {@link AnchorAgent} instead — a
 * ready-made loop around this class.
 */
public final class MerklonAnchor {

    /** Outcome of {@link #anchorCheckpoint}. */
    public enum Status {
        /** New checkpoint — its note hash was submitted for anchoring. */
        SUBMITTED,
        /** Exact same checkpoint as last time — nothing submitted, no credit spent. */
        ALREADY_ANCHORED
    }

    /** What was (or wasn't) anchored; input to {@link #collectProof}/{@link #awaitProof}. */
    public record Result(Status status, String origin, long treeSize, String rootHex,
                         String noteSha256, String anchorId) {}

    /**
     * Seam over the TrustBeat anchoring API — lets tests run without network.
     * Production code uses the {@link TrustBeat}-backed implementation the
     * builder creates.
     */
    public interface AnchorClient {
        AnchorJob submit(String sha256Hex, String clientRef);
        /** Proof for a submitted anchor, or null while the batch is still pending. */
        AnchorProof proofOrNull(String anchorId);
        /** Poll until the proof is ready (SDK defaults: 11 min timeout). */
        AnchorProof await(String anchorId);
        /** Local cryptographic verification of the Merkle inclusion proof. */
        boolean verify(AnchorProof proof);
    }

    public static final class Builder {
        private AnchorClient client;
        private byte[] logPublicKey;
        private Path evidenceDir = Path.of("merklon-evidence");

        /** Anchor through this TrustBeat SDK client (the normal case). */
        public Builder trustbeat(TrustBeat trustbeat) {
            Objects.requireNonNull(trustbeat, "trustbeat");
            this.client = new SdkAnchorClient(trustbeat);
            return this;
        }

        /** Test seam: anchor through a custom client instead of the SDK. */
        public Builder anchorClient(AnchorClient client) {
            this.client = Objects.requireNonNull(client, "client");
            return this;
        }

        /** The log's raw 32-byte Ed25519 public key, hex-encoded (64 chars). Required. */
        public Builder logPublicKeyHex(String hex) {
            byte[] key = HexFormat.of().parseHex(Objects.requireNonNull(hex, "logPublicKeyHex"));
            if (key.length != 32)
                throw new IllegalArgumentException("logPublicKeyHex must be 32 bytes (64 hex chars)");
            this.logPublicKey = key;
            return this;
        }

        /** Where notes, proofs and connector state are kept. Default: ./merklon-evidence */
        public Builder evidenceDir(Path dir) {
            this.evidenceDir = Objects.requireNonNull(dir, "evidenceDir");
            return this;
        }

        public MerklonAnchor build() {
            if (client == null) throw new IllegalStateException("trustbeat(...) or anchorClient(...) is required");
            if (logPublicKey == null) throw new IllegalStateException("logPublicKeyHex(...) is required");
            return new MerklonAnchor(client, logPublicKey, evidenceDir);
        }
    }

    private final AnchorClient client;
    private final byte[] logPublicKey;
    private final CheckpointState state;
    private final EvidenceStore evidence;

    private MerklonAnchor(AnchorClient client, byte[] logPublicKey, Path evidenceDir) {
        this.client = client;
        this.logPublicKey = logPublicKey.clone();
        this.state = new CheckpointState(evidenceDir.resolve("state.properties"));
        this.evidence = new EvidenceStore(evidenceDir);
    }

    /**
     * Verify and anchor one signed checkpoint note (the {@code text/plain} body of the
     * log's {@code GET /checkpoint}).
     *
     * @throws IllegalArgumentException if the note is not a well-formed checkpoint
     * @throws SecurityException        if the log's signature does not verify
     * @throws SplitViewException       if the note contradicts previously seen history
     */
    public Result anchorCheckpoint(String noteText) {
        CheckpointInfo cp = Checkpoints.parse(noteText);
        if (!Checkpoints.verifySignature(noteText, logPublicKey))
            throw new SecurityException(
                "checkpoint signature for log '" + cp.origin() + "' does not verify against the configured key");

        String origin = cp.origin();
        long treeSize = cp.treeSize();
        String rootHex = cp.rootHashHex();
        String noteSha256 = TrustBeat.hashBytes(noteText.getBytes(StandardCharsets.UTF_8));

        if (state.seenOrValidate(origin, treeSize, rootHex))
            return new Result(Status.ALREADY_ANCHORED, origin, treeSize, rootHex, noteSha256, null);

        AnchorJob job = client.submit(noteSha256, origin + "@" + treeSize);
        evidence.writeNote(origin, treeSize, rootHex, noteText);
        state.update(origin, treeSize, rootHex);
        return new Result(Status.SUBMITTED, origin, treeSize, rootHex, noteSha256, job.getId());
    }

    /**
     * Non-blocking proof pickup for a {@link Status#SUBMITTED} result: returns null while
     * the batch is still pending; once available, verifies the proof, archives it, and
     * returns it. Suited to a periodic loop (see {@link AnchorAgent}).
     */
    public AnchorProof collectProof(Result r) {
        requireSubmitted(r);
        AnchorProof proof = client.proofOrNull(r.anchorId());
        if (proof == null) return null;
        return checkAndArchive(r, proof);
    }

    /** Blocking variant of {@link #collectProof}: polls until the batch closes. */
    public AnchorProof awaitProof(Result r) {
        requireSubmitted(r);
        return checkAndArchive(r, client.await(r.anchorId()));
    }

    /** Where this checkpoint's evidence lives (note now, proof once collected). */
    public Path evidenceNoteFile(Result r) {
        return evidence.noteFile(r.origin(), r.treeSize(), r.rootHex());
    }

    public Path evidenceProofFile(Result r) {
        return evidence.proofFile(r.origin(), r.treeSize(), r.rootHex());
    }

    private AnchorProof checkAndArchive(Result r, AnchorProof proof) {
        if (!proof.getHash().equalsIgnoreCase(r.noteSha256()))
            throw new SecurityException("anchor proof " + proof.getId()
                + " is for hash " + proof.getHash() + ", expected " + r.noteSha256());
        if (!client.verify(proof))
            throw new SecurityException("anchor proof " + proof.getId() + " failed local Merkle verification");
        evidence.writeProof(r.origin(), r.treeSize(), r.rootHex(), proof);
        return proof;
    }

    private static void requireSubmitted(Result r) {
        if (r.status() != Status.SUBMITTED)
            throw new IllegalArgumentException("no proof to collect: status was " + r.status());
    }

    private static final class SdkAnchorClient implements AnchorClient {
        private final TrustBeat trustbeat;

        SdkAnchorClient(TrustBeat trustbeat) {
            this.trustbeat = trustbeat;
        }

        @Override public AnchorJob submit(String sha256Hex, String clientRef) {
            return trustbeat.anchor(sha256Hex, new TrustBeat.AnchorOptions().clientRef(clientRef));
        }

        @Override public AnchorProof proofOrNull(String anchorId) {
            return trustbeat.getProof(anchorId);
        }

        @Override public AnchorProof await(String anchorId) {
            return trustbeat.anchorWait(anchorId);
        }

        @Override public boolean verify(AnchorProof proof) {
            return trustbeat.verify(proof);
        }
    }
}
