package eu.trustbeat.merklon;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class CheckpointStateTest {

    @TempDir Path dir;

    private CheckpointState state() {
        return new CheckpointState(dir.resolve("state.properties"));
    }

    @Test
    void freshOriginIsUnseen() {
        assertFalse(state().seenOrValidate("example.org/log", 5, "aa"));
    }

    @Test
    void exactSameCheckpointIsSeen() {
        CheckpointState s = state();
        s.update("example.org/log", 5, "aa");
        assertTrue(s.seenOrValidate("example.org/log", 5, "aa"));
    }

    @Test
    void growthIsAccepted() {
        CheckpointState s = state();
        s.update("example.org/log", 5, "aa");
        assertFalse(s.seenOrValidate("example.org/log", 9, "bb"));
    }

    @Test
    void shrinkingLogIsSplitView() {
        CheckpointState s = state();
        s.update("example.org/log", 5, "aa");
        SplitViewException e =
            assertThrows(SplitViewException.class, () -> s.seenOrValidate("example.org/log", 4, "cc"));
        assertEquals(5, e.getLastSize());
        assertEquals(4, e.getSeenSize());
    }

    @Test
    void sameSizeDifferentRootIsSplitView() {
        CheckpointState s = state();
        s.update("example.org/log", 5, "aa");
        assertThrows(SplitViewException.class, () -> s.seenOrValidate("example.org/log", 5, "ff"));
    }

    @Test
    void statePersistsAcrossInstances() {
        state().update("example.org/log", 7, "aa");
        assertTrue(state().seenOrValidate("example.org/log", 7, "aa"));
        assertThrows(SplitViewException.class, () -> state().seenOrValidate("example.org/log", 6, "bb"));
    }

    @Test
    void originsAreIndependent() {
        CheckpointState s = state();
        s.update("log-one.example/a", 100, "aa");
        assertFalse(s.seenOrValidate("log-two.example/b", 1, "bb"));
    }
}
