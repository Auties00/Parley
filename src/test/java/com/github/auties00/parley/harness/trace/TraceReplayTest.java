package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.harness.DynamicNames;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.util.stream.Stream;

/// Replays every saved trace and the one `-Dparley.trace.replay` names ([TraceReplays]); the surefire name of each
/// replay is written with its display name ([DynamicNames]), since a trace saved before it renames it.
@DisplayName("trace harness: saved traces")
class TraceReplayTest {
    @TestFactory
    @DisplayName("replays every saved trace and the named one")
    Stream<DynamicNode> replay() throws IOException {
        return DynamicNames.recorded(TraceReplayTest.class, "replay", TraceReplays.replays().toList());
    }
}
