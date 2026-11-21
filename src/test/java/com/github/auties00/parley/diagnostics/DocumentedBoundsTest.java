package com.github.auties00.parley.diagnostics;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Keeps the module-level descriptions of the peer layer's bounds in step with the behaviour the classes document: the
/// event bound has the retained `RemoteDataChannel` exception and its channel refusal, and the configured thread
/// factory does not claim the listener threads of local tracks, which belong to no connection, and the data channel
/// lifetime states its clamp where callers read it.
@DisplayName("documented bounds")
class DocumentedBoundsTest {
    private static final Path SOURCES = Path.of("src", "main", "java");

    /// {@return a source file's text with its doc-comment prefixes and line breaks folded into single spaces}
    private static String text(Path path) throws IOException {
        return Files.readString(path).replaceAll("\\s*\\R\\s*(///\\s?)?", " ");
    }

    @Test
    @DisplayName("module-info, the README and the peer docs state the retained channel events and the refusal")
    void eventBound() throws IOException {
        var moduleInfo = text(SOURCES.resolve("module-info.java"));
        assertTrue(moduleInfo.contains("RemoteDataChannel") && moduleInfo.contains("MAX_PENDING_INCOMING_CHANNELS"),
                "module-info states the exception to the event bound");
        var readme = text(Path.of("README.md"));
        assertTrue(readme.contains("except a `RemoteDataChannel` event of an open channel"),
                "the README states the exception to the event bound");
        assertTrue(readme.contains("refused by resetting their streams"), "the README states the refusal");
        var peer = SOURCES.resolve(Path.of("com", "github", "auties00", "parley", "peer"));
        for (var file : new String[]{"PeerConnection.java", "PeerConnectionEvent.java"}) {
            assertTrue(text(peer.resolve(file)).contains("MAX_PENDING_INCOMING_CHANNELS"), file + " states the refusal");
        }
    }

    @Test
    @DisplayName("the configured thread factory does not claim the listener threads of local tracks")
    void threadFactory() throws IOException {
        var configuration = text(SOURCES.resolve(Path.of("com", "github", "auties00", "parley", "peer",
                "Configuration.java")));
        assertFalse(configuration.contains("every thread the connection and its tracks start"), "an old claim");
        assertTrue(configuration.contains("[LocalTrack#addListener(java.util.function.Consumer, ThreadFactory)]"));
    }

    @Test
    @DisplayName("the lifetime component and withMaxPacketLifeTime state the truncation and the 65,535 ms clamp")
    void lifetimeClamp() throws IOException {
        var source = text(SOURCES.resolve(Path.of("com", "github", "auties00", "parley", "datachannel",
                "DataChannelInit.java"))).replaceAll("\\s+", " ");
        var component = source.substring(source.indexOf("@param maxPacketLifeTime"), source.indexOf("@param protocol"));
        assertTrue(component.contains("truncated") && component.contains("clamped to it")
                && component.contains("[#MAX_RELIABILITY_VALUE] milliseconds"), component);
        var methodDoc = source.substring(source.indexOf("{@return a copy abandoning messages not delivered"),
                source.indexOf("public DataChannelInit withMaxPacketLifeTime"));
        assertTrue(methodDoc.contains("truncated to whole milliseconds")
                && methodDoc.contains("at most [#MAX_RELIABILITY_VALUE] milliseconds")
                && methodDoc.contains("is clamped to it"), methodDoc);
    }
}
