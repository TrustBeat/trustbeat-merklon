package eu.trustbeat.merklon;

import eu.trustbeat.sdk.AnchorJob;
import eu.trustbeat.sdk.AnchorProof;
import eu.trustbeat.sdk.TrustBeat;
import merklon.javadsl.Checkpoints;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class MerklonAnchorTest {

    private static final String ORIGIN = "test.example/log";

    @TempDir Path evidenceDir;

    private TestNotes notes;
    private FakeAnchorClient client;
    private MerklonAnchor anchor;

    /** In-memory AnchorClient: records submissions, serves configurable proofs. */
    static final class FakeAnchorClient implements MerklonAnchor.AnchorClient {
        record Submission(String hash, String clientRef) {}

        final List<Submission> submissions = new ArrayList<>();
        AnchorProof nextProof;          // returned by proofOrNull/await when set
        boolean verifyResult = true;
        private int counter;

        @Override public AnchorJob submit(String sha256Hex, String clientRef) {
            submissions.add(new Submission(sha256Hex, clientRef));
            return new AnchorJob("anchor-" + (++counter), sha256Hex, "SHA-256",
                "pending", "2026-07-19T12:00:00Z", false);
        }

        @Override public AnchorProof proofOrNull(String anchorId) { return nextProof; }
        @Override public AnchorProof await(String anchorId)       { return nextProof; }
        @Override public boolean verify(AnchorProof proof)        { return verifyResult; }

        AnchorProof proofFor(String hash) {
            return new AnchorProof("anchor-1", hash, "SHA-256", "batch-42", 3,
                "ab".repeat(32), List.of(), new byte[] {0x30, 0x03}, "rfc3161",
                "serial-1", "Certum QTSA (Poland)", "2026-07-19T12:10:00Z", null, null);
        }
    }

    @BeforeEach
    void setUp() {
        notes = new TestNotes();
        client = new FakeAnchorClient();
        anchor = new MerklonAnchor.Builder()
            .anchorClient(client)
            .logPublicKeyHex(notes.publicKeyHex)
            .evidenceDir(evidenceDir)
            .build();
    }

    @Test
    void testNoteHelperProducesNotesTheRealFacadeAccepts() {
        String note = notes.note(ORIGIN, 3, TestNotes.root(3));
        assertEquals(ORIGIN, Checkpoints.parse(note).origin());
        assertTrue(Checkpoints.verifySignature(note, notes.rawPublicKey.clone()));
    }

    @Test
    void validCheckpointIsSubmittedWithNoteHashAndClientRef() throws Exception {
        String note = notes.note(ORIGIN, 3, TestNotes.root(3));
        MerklonAnchor.Result r = anchor.anchorCheckpoint(note);

        assertEquals(MerklonAnchor.Status.SUBMITTED, r.status());
        assertEquals(3, r.treeSize());
        assertEquals("anchor-1", r.anchorId());
        assertEquals(TrustBeat.hashBytes(note.getBytes(StandardCharsets.UTF_8)), r.noteSha256());

        assertEquals(1, client.submissions.size());
        assertEquals(r.noteSha256(), client.submissions.get(0).hash());
        assertEquals(ORIGIN + "@3", client.submissions.get(0).clientRef());

        // the exact anchored note is archived immediately
        assertEquals(note, Files.readString(anchor.evidenceNoteFile(r)));
    }

    @Test
    void unchangedCheckpointIsSkippedWithoutSubmitting() {
        String note = notes.note(ORIGIN, 3, TestNotes.root(3));
        anchor.anchorCheckpoint(note);
        MerklonAnchor.Result again = anchor.anchorCheckpoint(note);

        assertEquals(MerklonAnchor.Status.ALREADY_ANCHORED, again.status());
        assertNull(again.anchorId());
        assertEquals(1, client.submissions.size()); // no credit spent twice
    }

    @Test
    void grownLogIsAnchoredAgain() {
        anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3)));
        MerklonAnchor.Result r = anchor.anchorCheckpoint(notes.note(ORIGIN, 8, TestNotes.root(8)));
        assertEquals(MerklonAnchor.Status.SUBMITTED, r.status());
        assertEquals(2, client.submissions.size());
    }

    @Test
    void shrinkingLogRaisesSplitViewAndDoesNotSubmit() {
        anchor.anchorCheckpoint(notes.note(ORIGIN, 8, TestNotes.root(8)));
        assertThrows(SplitViewException.class,
            () -> anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3))));
        assertEquals(1, client.submissions.size());
    }

    @Test
    void sameSizeDifferentRootRaisesSplitView() {
        anchor.anchorCheckpoint(notes.note(ORIGIN, 8, TestNotes.root(1)));
        assertThrows(SplitViewException.class,
            () -> anchor.anchorCheckpoint(notes.note(ORIGIN, 8, TestNotes.root(2))));
    }

    @Test
    void noteSignedByAnotherKeyIsRejected() {
        TestNotes otherKey = new TestNotes();
        String forged = otherKey.note(ORIGIN, 3, TestNotes.root(3));
        assertThrows(SecurityException.class, () -> anchor.anchorCheckpoint(forged));
        assertTrue(client.submissions.isEmpty());
    }

    @Test
    void malformedNoteIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> anchor.anchorCheckpoint("not a note"));
    }

    @Test
    void collectProofReturnsNullWhileBatchPending() {
        MerklonAnchor.Result r = anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3)));
        assertNull(anchor.collectProof(r)); // fake has no proof configured yet
    }

    @Test
    void collectedProofIsVerifiedAndArchived() throws Exception {
        MerklonAnchor.Result r = anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3)));
        client.nextProof = client.proofFor(r.noteSha256());

        AnchorProof proof = anchor.collectProof(r);

        assertNotNull(proof);
        String json = Files.readString(anchor.evidenceProofFile(r));
        assertTrue(json.contains("\"batch_id\": \"batch-42\""));
        assertTrue(json.contains("\"provider\": \"Certum QTSA (Poland)\""));
    }

    @Test
    void proofForDifferentHashIsRejected() {
        MerklonAnchor.Result r = anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3)));
        client.nextProof = client.proofFor("ff".repeat(32));
        assertThrows(SecurityException.class, () -> anchor.collectProof(r));
        assertFalse(Files.exists(anchor.evidenceProofFile(r)));
    }

    @Test
    void proofFailingLocalVerificationIsRejected() {
        MerklonAnchor.Result r = anchor.anchorCheckpoint(notes.note(ORIGIN, 3, TestNotes.root(3)));
        client.nextProof = client.proofFor(r.noteSha256());
        client.verifyResult = false;
        assertThrows(SecurityException.class, () -> anchor.awaitProof(r));
    }

    @Test
    void collectProofOnSkippedResultIsAnError() {
        String note = notes.note(ORIGIN, 3, TestNotes.root(3));
        anchor.anchorCheckpoint(note);
        MerklonAnchor.Result skipped = anchor.anchorCheckpoint(note);
        assertThrows(IllegalArgumentException.class, () -> anchor.collectProof(skipped));
    }
}
