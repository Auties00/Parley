package com.github.auties00.parley.harness.sdp.tap;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/// The SDP grammar post-check of the whole suite, registered for every test class through the JUnit service file:
/// it installs [SdpTapAgent] before the first class, and when a top-level class ends it checks every description,
/// candidate and attribute line Parley wrote while it ran against the RFC grammar, failing the class with the rules
/// they broke.
///
/// A rejected line covered by an approved row of `sdp-differences.tsv` (kind `EMITTED`) passes; one covered only by
/// an unapproved row fails the class in CI and, locally, skips its case of the account by name, with the rows, as
/// [com.github.auties00.parley.harness.sdp.SdpDifferences#judge(String, java.util.List)] does. The classes of `harness.sdp`, which judge the lines
/// they write themselves, are not judged twice. Each top-level class is a case of the account
/// `target/harness/sdp-tap-<pid>.tsv` ([CaseLedger]), so a class that wrote nothing is still on record.
///
/// A class that starts while another top-level class is running (one a test runs through a launcher of its own, as the
/// accounting's tests run their fixtures) is not a case of its own: what it writes belongs to the class that runs it,
/// whose record it must not clear, and its end must not verify the account while that class is still running.
public final class SdpTapExtension implements BeforeAllCallback, AfterAllCallback {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-tap-" + ProcessHandle.current().pid());

    /// The classes the tap checked in this JVM.
    private static final java.util.concurrent.atomic.AtomicInteger RAN = new java.util.concurrent.atomic.AtomicInteger();

    /// The top-level class the tap is checking, or `null` between classes; guarded by the class.
    private static String running;

    /// The store key that marks a class run inside another top-level class.
    private static final String INSIDE = "sdp-tap-inside";

    /// {@return whether `context` is the class the tap is checking; a class that starts inside it is marked}
    private static synchronized boolean claim(ExtensionContext context) {
        if (running != null) {
            context.getStore(ExtensionContext.Namespace.GLOBAL).put(INSIDE + context.getUniqueId(), Boolean.TRUE);
            return false;
        }
        running = context.getRequiredTestClass().getName();
        return true;
    }

    /// {@return whether `context` is the class the tap is checking, releasing it}
    private static synchronized boolean release(ExtensionContext context) {
        if (context.getStore(ExtensionContext.Namespace.GLOBAL).remove(INSIDE + context.getUniqueId()) != null) {
            return false;
        }
        running = null;
        return true;
    }

    private static boolean topLevel(ExtensionContext context) {
        var type = context.getRequiredTestClass();
        return !type.isAnnotationPresent(Nested.class);
    }

    @Override
    public void beforeAll(ExtensionContext context) {
        if (!SdpTap.enabled() || !topLevel(context) || !claim(context)) {
            return;
        }
        var problem = SdpTapAgent.install();
        if (problem != null && System.getenv("CI") != null) {
            throw new IllegalStateException(problem);
        }
        var name = context.getRequiredTestClass().getName();
        SdpTap.begin(name);
        if (problem != null) {
            // locally a tap that cannot be installed is on record, never a pass
            LEDGER.reject(name, "the SDP tap is not installed: " + problem);
        } else {
            LEDGER.plan(name);
        }
    }

    @Override
    public void afterAll(ExtensionContext context) throws Exception {
        if (!SdpTap.enabled() || !topLevel(context) || !release(context)) {
            return;
        }
        var name = context.getRequiredTestClass().getName();
        var judge = SdpTap.SELF_JUDGING.stream().noneMatch(name::startsWith);
        if (SdpTapAgent.install() != null) {
            return;
        }
        RAN.incrementAndGet();
        try {
            run(name, () -> {
                var result = SdpTap.check(judge);
                if (!result.errors().isEmpty()) {
                    throw new AssertionError("the SDP tap failed while recording: " + result.errors());
                }
                if (!result.rejected().isEmpty()) {
                    throw new AssertionError("the SDP tap found lines Parley wrote that the RFC grammar rejects, by "
                            + "rule and writer: " + result.rejected() + "; for example " + result.examples());
                }
                if (!result.unapproved().isEmpty()) {
                    var message = "the SDP tap found lines covered only by rows the owner has not approved: "
                            + result.unapproved();
                    if (System.getenv("CI") != null) {
                        throw new AssertionError(message);
                    }
                    throw new org.opentest4j.TestAbortedException("difference:unapproved " + message);
                }
            });
        } finally {
            LEDGER.verify();
        }
    }

    /// Runs the check of a class through the account, rethrowing what it throws as `afterAll` may.
    private static void run(String name, org.junit.jupiter.api.function.Executable body) throws Exception {
        try {
            LEDGER.run(name, body);
        } catch (Exception | Error failure) {
            throw failure;
        } catch (Throwable other) {
            throw new AssertionError(other);
        }
    }
}
