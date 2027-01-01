package com.github.auties00.parley.accounting;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/// Records the work a test repeats inside its own body, which surefire never sees: a test that sends a stream again
/// because the first attempt met an environment fault is a test run again, and the build must list it by name like
/// any other rerun.
///
/// Each call appends one row to `reruns-<pid>.reruns` in the accounting directory (the one the
/// [TestAccountingListener] writes, `parley.test.accounting`, and nothing when that is `off`): the test class, the
/// test method, the display name of the invocation and the reason, tab-separated. `.github/scripts/test-accounting.py`
/// lists every row and fails the build on it, as it does on surefire's own reruns.
public final class InTestReruns {
    /// Serializes the appends of the tests of one JVM.
    private static final Object LOCK = new Object();

    private InTestReruns() {
    }

    /// Records that a test repeated its work.
    ///
    /// @param testClass   the test class
    /// @param method      the test method
    /// @param displayName the display name of the invocation, which tells the cases of a parameterized test apart
    /// @param reason      why the work was repeated, such as the message of the tool that failed
    public static void record(Class<?> testClass, String method, String displayName, String reason) {
        var value = System.getProperty(TestAccountingListener.DIRECTORY_PROPERTY, "target/test-accounting");
        if (value.equals("off")) {
            return;
        }
        record(Path.of(value), testClass, method, displayName, reason);
    }

    /// Records that a test repeated its work, in `directory`.
    static void record(Path directory, Class<?> testClass, String method, String displayName, String reason) {
        var row = String.join("\t", clean(testClass.getName()), clean(method), clean(displayName), clean(reason))
                + "\n";
        synchronized (LOCK) {
            try {
                Files.createDirectories(directory);
                Files.writeString(directory.resolve("reruns-" + ProcessHandle.current().pid() + ".reruns"), row,
                        StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException exception) {
                throw new UncheckedIOException(exception);
            }
        }
    }

    /// {@return `text` on one line: tabs, carriage returns and line feeds replaced, cut at 500 characters}
    private static String clean(String text) {
        var line = text.replace('\t', ' ').replace("\r", "").replace('\n', ' ').strip();
        return line.isEmpty() ? "-" : line.length() > 500 ? line.substring(0, 500) + "..." : line;
    }
}
