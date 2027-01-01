package com.github.auties00.parley.it;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/// The list of the ways a browser legitimately differs from what a browser check expects, `browser-differences.tsv`
/// next to this class: one row per difference and browser, with whether the owner approved it and the reason.
///
/// A check that meets a difference calls [#accept] (the check continues without the part the browser cannot
/// confirm) or [#skip] (the whole scenario cannot run in that browser). An approved row lets it through, named in
/// the build log. A row the owner has not approved, or no row at all, fails a required run
/// ([InteropRequirement#required()], the CI browser jobs) and skips a developer run, naming the row either way, so a
/// difference is never passed silently and never excused without the owner. An unapproved [#accept] inside a
/// [scenario][#within] does not end it: the scenario's other checks still run, and [#within] fails or skips it at the
/// end with every difference it met.
final class BrowserDifferences {
    /// The resource holding the rows.
    static final String RESOURCE = "browser-differences.tsv";

    /// The unapproved differences the running scenario met, `null` outside [#within].
    private static final ThreadLocal<List<String>> PENDING = new ThreadLocal<>();

    private BrowserDifferences() {
    }

    /// A scenario body.
    @FunctionalInterface
    interface Body {
        void run() throws Exception;
    }

    /// Runs `body`, then fails a required run, or skips a developer run, when it met an unapproved difference
    /// through [#accept]; a body that fails has those differences added to its message, each after a line of its
    /// own, so a failure that matches a known bug cannot carry an unapproved difference unseen.
    static void within(Body body) throws Exception {
        var pending = new ArrayList<String>();
        PENDING.set(pending);
        try {
            body.run();
        } catch (AssertionError failure) {
            if (pending.isEmpty()) {
                throw failure;
            }
            var all = new AssertionError(failure.getMessage() + "\n--- and " + pending.size()
                    + " unapproved differences:\n" + String.join("\n", pending), failure);
            throw all;
        } catch (Throwable failure) {
            pending.forEach(message -> failure.addSuppressed(new AssertionError(message)));
            throw failure;
        } finally {
            PENDING.remove();
        }
        if (!pending.isEmpty()) {
            var message = String.join("\n", pending);
            if (InteropRequirement.required()) {
                Assertions.fail(message + "\n(parley.interop.required is set, so this fails)");
            }
            Assumptions.abort(message);
        }
    }

    /// One row.
    ///
    /// @param id       what differs, such as `stats.transport.srtpCipher`
    /// @param browser  the browser's [name][Browser#name()]
    /// @param tests    the glob of the scenario methods the difference skips, `-` when it skips none
    /// @param approved whether the owner approved it
    /// @param reason   why the difference is legitimate
    record Row(String id, String browser, String tests, boolean approved, String reason) {
    }

    /// {@return every row of [#RESOURCE]}
    static List<Row> rows() {
        String text;
        try {
            text = BrowserPage.resource(RESOURCE);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        var rows = new ArrayList<Row>();
        var number = 0;
        for (var line : text.split("\n")) {
            number++;
            line = line.stripTrailing();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            var fields = line.split("\t", -1);
            if (fields.length != 5 || !(fields[3].equals("yes") || fields[3].equals("no"))) {
                throw new IllegalStateException(RESOURCE + ":" + number + ": a row is id, browser, tests, approved "
                        + "(yes or no) and reason: " + line);
            }
            rows.add(new Row(fields[0], fields[1], fields[2], fields[3].equals("yes"), fields[4]));
        }
        return List.copyOf(rows);
    }

    /// {@return the row of `id` for `browser`}
    static Optional<Row> row(Browser browser, String id) {
        return rows().stream().filter(row -> row.id().equals(id) && row.browser().equals(browser.name()))
                .findFirst();
    }

    /// Lets a check go on without what `browser` does not confirm when the row of `id` is approved; otherwise fails a
    /// required run, and skips a developer run.
    ///
    /// @param observed what the browser did instead, for the message
    static void accept(Browser browser, String id, String observed) {
        var row = row(browser, id);
        if (row.isPresent() && row.get().approved()) {
            System.out.println("[interop] approved browser difference " + id + " (" + browser.name() + "): "
                    + observed);
            BrowserChecks.difference(id, true, observed);
            return;
        }
        var pending = PENDING.get();
        if (pending != null) {
            BrowserChecks.difference(id, false, observed);
            pending.add(message(browser, id, observed, row));
            return;
        }
        refuse(browser, id, observed, row);
    }

    /// Skips the scenario when the row of `id` for `browser` is approved; otherwise fails a required run, and skips a
    /// developer run.
    ///
    /// @param observed what the browser did instead, for the message
    static void skip(Browser browser, String id, String observed) {
        var row = row(browser, id);
        if (row.isPresent() && row.get().approved()) {
            Assumptions.abort("approved browser difference " + id + " (" + browser.name() + "): " + observed + "; "
                    + row.get().reason());
        }
        refuse(browser, id, observed, row);
    }

    /// Continues when `condition` holds, and otherwise [skips][#skip] the scenario through the row of `id`.
    static void require(Browser browser, String id, boolean condition, String observed) {
        if (!condition) {
            skip(browser, id, observed);
        }
    }

    /// {@return the message of a difference the list does not approve}
    private static String message(Browser browser, String id, String observed, Optional<Row> row) {
        return browser.name() + " differs (" + observed + ") through " + (row.isPresent()
                ? "the row " + id + " of " + RESOURCE + ", which the owner has not approved"
                : "no row of " + RESOURCE + " (id " + id + ")");
    }

    private static void refuse(Browser browser, String id, String observed, Optional<Row> row) {
        var message = message(browser, id, observed, row);
        if (InteropRequirement.required()) {
            Assertions.fail(message + " (parley.interop.required is set, so this fails)");
        }
        Assumptions.abort(message);
    }
}
