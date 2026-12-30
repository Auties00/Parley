package com.github.auties00.parley.harness.trace;

import org.junit.platform.launcher.LauncherSession;
import org.junit.platform.launcher.LauncherSessionListener;

/// Installs the seeded randomness of traces ([TraceRandomAgent]) when the JUnit launcher session opens, before the
/// tests are discovered and before any of them initializes a Parley class, so the generators Parley's static
/// initializers create are rewritten ones. Outside a trace a rewritten call site draws the JDK's own randomness, as it
/// did before.
///
/// Registered as a JUnit platform launcher session listener (`META-INF/services`); `-Dparley.trace.random=false`
/// turns it off.
public final class TraceRandomInstaller implements LauncherSessionListener {
    @Override
    public void launcherSessionOpened(LauncherSession session) {
        TraceRandomAgent.install();
    }
}
