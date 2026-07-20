package eu.trustbeat.merklon;

import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Properties;

/**
 * Persists the last anchored checkpoint per log origin, so restarts keep the
 * append-only watch intact. Backed by a small java.util.Properties file:
 * one entry per origin, value {@code "<treeSize>:<rootHex>"}.
 *
 * This is a monotonicity check, not a full RFC 9162 consistency proof — it catches
 * a log that shrinks or rewrites a size it already published to us. Full
 * consistency verification against the log's proof endpoint can be layered on later.
 */
final class CheckpointState {

    record Entry(long treeSize, String rootHex) {}

    private final Path file;

    CheckpointState(Path file) {
        this.file = file;
    }

    /** The last recorded checkpoint for {@code origin}, if any. */
    synchronized Optional<Entry> last(String origin) {
        Properties props = load();
        String raw = props.getProperty(origin);
        if (raw == null) return Optional.empty();
        int sep = raw.indexOf(':');
        if (sep < 0) return Optional.empty(); // corrupt entry: treat as unseen
        try {
            return Optional.of(new Entry(Long.parseLong(raw.substring(0, sep)), raw.substring(sep + 1)));
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    /**
     * Validates {@code (treeSize, rootHex)} against the recorded history of {@code origin}.
     *
     * @return true if this exact checkpoint was already recorded (caller should skip),
     *         false if it is new and consistent (caller should anchor then {@link #update})
     * @throws SplitViewException if the log shrank or rewrote an already-seen size
     */
    synchronized boolean seenOrValidate(String origin, long treeSize, String rootHex) {
        Optional<Entry> lastOpt = last(origin);
        if (lastOpt.isEmpty()) return false;
        Entry lastEntry = lastOpt.get();
        if (treeSize == lastEntry.treeSize() && rootHex.equals(lastEntry.rootHex())) return true;
        if (treeSize < lastEntry.treeSize()
            || (treeSize == lastEntry.treeSize() && !rootHex.equals(lastEntry.rootHex()))) {
            throw new SplitViewException(origin, lastEntry.treeSize(), lastEntry.rootHex(), treeSize, rootHex);
        }
        return false;
    }

    /** Records {@code (treeSize, rootHex)} as the latest checkpoint for {@code origin}. */
    synchronized void update(String origin, long treeSize, String rootHex) {
        Properties props = load();
        props.setProperty(origin, treeSize + ":" + rootHex);
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            try (Writer w = Files.newBufferedWriter(file)) {
                props.store(w, "trustbeat-merklon connector state — last anchored checkpoint per log origin");
            }
        } catch (IOException e) {
            throw new UncheckedIOException("cannot write state file " + file, e);
        }
    }

    private Properties load() {
        Properties props = new Properties();
        if (Files.exists(file)) {
            try (Reader r = Files.newBufferedReader(file)) {
                props.load(r);
            } catch (IOException e) {
                throw new UncheckedIOException("cannot read state file " + file, e);
            }
        }
        return props;
    }
}
