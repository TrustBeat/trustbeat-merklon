package eu.trustbeat.merklon;

/**
 * The log presented a checkpoint that contradicts its previously observed history:
 * the tree shrank, or the same tree size carries a different root hash.
 *
 * This is the tamper signal a transparency log exists to produce. It must never be
 * swallowed — surface it to an operator. The connector refuses to anchor the
 * offending checkpoint and keeps the previously recorded state as evidence.
 */
public final class SplitViewException extends RuntimeException {

    private final String origin;
    private final long   lastSize;
    private final String lastRootHex;
    private final long   seenSize;
    private final String seenRootHex;

    public SplitViewException(String origin, long lastSize, String lastRootHex,
                              long seenSize, String seenRootHex) {
        super("split view for log '" + origin + "': previously size " + lastSize
            + " root " + lastRootHex + ", now size " + seenSize + " root " + seenRootHex);
        this.origin      = origin;
        this.lastSize    = lastSize;
        this.lastRootHex = lastRootHex;
        this.seenSize    = seenSize;
        this.seenRootHex = seenRootHex;
    }

    public String getOrigin()      { return origin; }
    public long   getLastSize()    { return lastSize; }
    public String getLastRootHex() { return lastRootHex; }
    public long   getSeenSize()    { return seenSize; }
    public String getSeenRootHex() { return seenRootHex; }
}
