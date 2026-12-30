package com.github.auties00.parley.fuzz;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The judge of [FuzzRun]: which rejections are clean. The exceptions carry stack traces written by hand, so that the
/// frame that threw them (a JDK method called by a Parley frame, or Parley itself) is the one each case names. The
/// documented steps look their row up in a table of the test's own, since `fuzz-differences.tsv` has no row.
@DisplayName("FuzzRun")
class FuzzRunTest {
    private static final String ROW = "FuzzRunTest.parse:IllegalArgumentException";
    private static final Map<String, FuzzDifferences.Row> ROWS = Map.of(ROW,
            new FuzzDifferences.Row(ROW, true, "the documented rejection these tests judge"));

    private static IllegalArgumentException thrownAt(String message, StackTraceElement... frames) {
        var exception = new IllegalArgumentException(message);
        exception.setStackTrace(frames);
        return exception;
    }

    private static StackTraceElement frame(String type, String method) {
        return new StackTraceElement(type, method, null, -1);
    }

    @Test
    @DisplayName("fails a documented exception that a JDK method threw on arguments of Parley's making")
    void topLevelJdkMisuse() {
        var run = new FuzzRun("FuzzRunTest.topLevel", ROWS);
        var misuse = thrownAt("port out of range:70000",
                frame("java.net.InetSocketAddress", "checkPort"),
                frame("java.net.InetSocketAddress", "createUnresolved"),
                frame("com.github.auties00.parley.ice.IceCandidate", "parse"));
        var failure = assertThrows(AssertionError.class, () -> run.documented("parse", ROW,
                IllegalArgumentException.class, () -> {
                    throw misuse;
                }));
        assertTrue(failure.getMessage().contains("turned an internal failure into a rejection"), failure.getMessage());
    }

    @Test
    @DisplayName("fails a documented exception whose cause is a JDK misuse")
    void causeJdkMisuse() {
        var run = new FuzzRun("FuzzRunTest.cause", ROWS);
        var wrapped = thrownAt("malformed candidate", frame("com.github.auties00.parley.ice.IceCandidate", "parse"));
        wrapped.initCause(thrownAt("Illegal Capacity: -2", frame("java.util.ArrayList", "<init>"),
                frame("com.github.auties00.parley.ice.IceCandidate", "parse")));
        assertThrows(AssertionError.class, () -> run.documented("parse", ROW, IllegalArgumentException.class, () -> {
            throw wrapped;
        }));
    }

    @Test
    @DisplayName("accepts a documented exception Parley threw, or a JDK validator threw for it")
    void cleanRejections() throws Exception {
        var run = new FuzzRun("FuzzRunTest.clean", ROWS);
        var own = thrownAt("malformed candidate", frame("com.github.auties00.parley.ice.IceCandidate", "parse"));
        assertTrue(run.documented("parse", ROW, IllegalArgumentException.class, () -> {
            throw own;
        }).isEmpty());
        var number = new NumberFormatException("For input string: \"x\"");
        number.setStackTrace(new StackTraceElement[]{frame("java.lang.Integer", "parseInt"),
                frame("com.github.auties00.parley.ice.IceCandidate", "parse")});
        assertTrue(run.documented("parse", ROW, IllegalArgumentException.class, () -> {
            throw number;
        }).isEmpty());
        assertEquals(2, run.rejections().size());
    }

    @Test
    @DisplayName("lets any other exception escape a documented step")
    void otherExceptionsEscape() {
        var run = new FuzzRun("FuzzRunTest.other", ROWS);
        assertThrows(IllegalStateException.class, () -> run.documented("parse", ROW, IllegalArgumentException.class,
                () -> {
                    throw new IllegalStateException("not documented");
                }));
    }

    @Test
    @DisplayName("fails a checked rejection that hides an internal failure")
    void checkedRejection() {
        var run = Fuzz.start("FuzzRunTest.checked");
        var hidden = new IOException("bad", new NullPointerException());
        assertThrows(AssertionError.class, () -> run.step("decode", IOException.class, () -> {
            throw hidden;
        }));
    }
}
