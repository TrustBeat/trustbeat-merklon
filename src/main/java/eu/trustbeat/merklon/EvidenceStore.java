package eu.trustbeat.merklon;

import eu.trustbeat.sdk.AnchorProof;
import eu.trustbeat.sdk.ProofStep;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

/**
 * Customer-side evidence archive. For every anchored checkpoint it keeps two files
 * under {@code <dir>/<origin>/}:
 *
 * <pre>
 *   &lt;treeSize&gt;-&lt;root12&gt;.note        the exact signed checkpoint note that was anchored
 *   &lt;treeSize&gt;-&lt;root12&gt;.proof.json  the TrustBeat anchor proof (Merkle path + RFC 3161 token)
 * </pre>
 *
 * Together they verify offline: SHA-256(note) → Merkle path → batch root → qualified
 * timestamp token. The archive must survive independently of TrustBeat — it is the
 * customer's property and their auditor artifact.
 */
final class EvidenceStore {

    private final Path dir;

    EvidenceStore(Path dir) {
        this.dir = dir;
    }

    Path noteFile(String origin, long treeSize, String rootHex) {
        return logDir(origin).resolve(baseName(treeSize, rootHex) + ".note");
    }

    Path proofFile(String origin, long treeSize, String rootHex) {
        return logDir(origin).resolve(baseName(treeSize, rootHex) + ".proof.json");
    }

    void writeNote(String origin, long treeSize, String rootHex, String noteText) {
        write(noteFile(origin, treeSize, rootHex), noteText.getBytes(StandardCharsets.UTF_8));
    }

    void writeProof(String origin, long treeSize, String rootHex, AnchorProof proof) {
        write(proofFile(origin, treeSize, rootHex), toJson(proof).getBytes(StandardCharsets.UTF_8));
    }

    private Path logDir(String origin) {
        return dir.resolve(sanitize(origin));
    }

    private static String baseName(long treeSize, String rootHex) {
        return treeSize + "-" + rootHex.substring(0, Math.min(12, rootHex.length()));
    }

    /** Origins are URL-ish ({@code host/path}); keep them filesystem-safe. */
    static String sanitize(String origin) {
        return origin.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private void write(Path path, byte[] bytes) {
        try {
            Files.createDirectories(path.getParent());
            Files.write(path, bytes);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write evidence file " + path, e);
        }
    }

    /** Serialize the proof for the archive. Field names mirror the TrustBeat API. */
    static String toJson(AnchorProof p) {
        StringBuilder sb = new StringBuilder(512);
        sb.append("{\n");
        field(sb, "id", p.getId()).append(",\n");
        field(sb, "hash", p.getHash()).append(",\n");
        field(sb, "hash_algorithm", p.getHashAlgorithm()).append(",\n");
        field(sb, "batch_id", p.getBatchId()).append(",\n");
        sb.append("  \"leaf_index\": ").append(p.getLeafIndex()).append(",\n");
        field(sb, "merkle_root", p.getMerkleRoot()).append(",\n");
        sb.append("  \"proof_path\": [");
        for (int i = 0; i < p.getProofPath().size(); i++) {
            ProofStep s = p.getProofPath().get(i);
            if (i > 0) sb.append(", ");
            sb.append("{\"sibling\": \"").append(escape(s.getSibling()))
              .append("\", \"side\": \"").append(escape(s.getSide())).append("\"}");
        }
        sb.append("],\n");
        String tokenB64 = p.getToken() == null ? null : Base64.getEncoder().encodeToString(p.getToken());
        field(sb, "token", tokenB64).append(",\n");
        field(sb, "token_format", p.getTokenFormat()).append(",\n");
        field(sb, "tsa_serial", p.getTsaSerial()).append(",\n");
        field(sb, "provider", p.getProvider()).append(",\n");
        field(sb, "anchored_at", p.getAnchoredAt()).append(",\n");
        field(sb, "client_ref", p.getClientRef()).append("\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static StringBuilder field(StringBuilder sb, String name, String value) {
        sb.append("  \"").append(name).append("\": ");
        if (value == null) sb.append("null");
        else sb.append('"').append(escape(value)).append('"');
        return sb;
    }

    private static String escape(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"'  -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }
}
