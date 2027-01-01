package com.github.auties00.parley.it;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Predicate;

/// `peer.html` open in a browser, with the [SignalingServer] that serves it: the test runs scripts in the page and
/// reads their results.
///
/// A script is the body of an async JavaScript function of the page's `ctx` object; [#run(String)] waits for its
/// result and throws when the script throws. Values are passed into a script as literals, through [#js(String)].
final class BrowserPage implements AutoCloseable {
    /// How long a script may run by default.
    static final Duration SCRIPT_TIMEOUT = Duration.ofSeconds(30);

    /// How long a browser may take to start and load the page; a cold start on a loaded machine can take tens of
    /// seconds.
    static final Duration LOAD_TIMEOUT = Duration.ofSeconds(90);

    private final Browser browser;
    private final SignalingServer server;
    private final Browser.Session session;
    private final String userAgent;
    private int commands;

    private BrowserPage(Browser browser, SignalingServer server, Browser.Session session, String userAgent) {
        this.browser = browser;
        this.server = server;
        this.session = session;
        this.userAgent = userAgent;
    }

    /// Opens the page in a new instance of `browser` and waits until it has loaded.
    ///
    /// @param browser    the browser
    /// @param executable its executable
    /// @param options    how the browser is set up
    /// @param synthetic  whether the page generates its media instead of using the browser's fake devices; always
    ///                   the case for a browser without fake devices
    /// @throws AssertionError if the page does not load within [#LOAD_TIMEOUT]
    static BrowserPage open(Browser browser, Path executable, Browser.LaunchOptions options, boolean synthetic)
            throws IOException, InterruptedException {
        var server = SignalingServer.start(resource("peer.html"));
        Browser.Session session = null;
        try {
            var media = synthetic || !browser.fakeDevices() ? "synthetic" : "fake";
            session = browser.launch(executable, server.url() + "?browser=" + browser.name() + "&media=" + media,
                    options);
            var loaded = server.await("ready", LOAD_TIMEOUT);
            if (loaded.isEmpty()) {
                throw new AssertionError(browser.name() + " did not load the page within " + LOAD_TIMEOUT + "; "
                        + session.diagnostics());
            }
            return new BrowserPage(browser, server, session, loaded.get());
        } catch (IOException | InterruptedException | RuntimeException | Error exception) {
            if (session != null) {
                session.close();
            }
            server.close();
            throw exception;
        }
    }

    /// {@return the browser the page runs in}
    Browser browser() {
        return browser;
    }

    /// Runs `script` in the page and returns its result, waiting up to [#SCRIPT_TIMEOUT].
    String run(String script) throws InterruptedException {
        return run(script, SCRIPT_TIMEOUT);
    }

    /// Runs `script` in the page and returns its result: a string as is, any other value as JSON, `""` for none.
    ///
    /// @throws AssertionError if the script throws or does not finish within `timeout`
    String run(String script, Duration timeout) throws InterruptedException {
        var id = ++commands;
        server.publish("cmd/" + id, script);
        var outcome = server.await("result/" + id, timeout).orElseThrow(() -> new AssertionError(
                "script " + id + " did not finish within " + timeout + ": " + script.strip() + "; " + diagnostics()));
        var newline = outcome.indexOf('\n');
        var status = newline < 0 ? outcome : outcome.substring(0, newline);
        var value = newline < 0 ? "" : outcome.substring(newline + 1);
        if (!status.equals("ok")) {
            throw new AssertionError("script " + id + " failed in " + browser.name() + ": " + value + "\nscript: "
                    + script.strip());
        }
        SdpCaptures.offer(this, value);
        return value;
    }

    /// Runs `script` every 250 ms until its result satisfies `condition`, returning that result.
    ///
    /// @throws AssertionError with the last result if none satisfies `condition` within `timeout`
    String poll(String script, Predicate<String> condition, Duration timeout, String what)
            throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        var last = "";
        while (System.nanoTime() < deadline) {
            last = run(script);
            if (condition.test(last)) {
                return last;
            }
            Thread.sleep(250);
        }
        throw new AssertionError(browser.name() + " never reported " + what + "; last " + last);
    }

    /// Waits for a page report that satisfies `condition`, returning it.
    ///
    /// @throws AssertionError with the last report if none satisfies `condition` within `timeout`
    Map<String, String> awaitReport(Predicate<Map<String, String>> condition, Duration timeout)
            throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        var last = Map.<String, String>of();
        while (System.nanoTime() < deadline) {
            var text = server.latest("report");
            if (text.isPresent()) {
                last = parseReport(text.get());
                if (condition.test(last)) {
                    return last;
                }
            }
            Thread.sleep(250);
        }
        throw new AssertionError(browser.name() + " never reported the expected state; last report " + last
                + ", page log " + server.logs());
    }

    /// {@return the latest report of the page, parsed}
    Map<String, String> latestReport() {
        return server.latest("report").map(BrowserPage::parseReport).orElse(Map.of());
    }

    /// {@return the browser's user agent, which names its version}
    String userAgent() {
        return userAgent;
    }

    /// {@return the browser's user agent, the page log, the script the page last started, the latest report and the end
    /// of the browser's log}
    String diagnostics() {
        return "user agent " + userAgent + "; page log " + server.logs() + "; script running "
                + server.latest("running").orElse("none") + "; last report " + server.latest("report").orElse("none")
                + "; " + session.diagnostics();
    }

    /// {@return `text` as a JavaScript string literal}
    static String js(String text) {
        var result = new StringBuilder(text.length() + 16).append('"');
        for (var index = 0; index < text.length(); index++) {
            var c = text.charAt(index);
            switch (c) {
                case '"' -> result.append("\\\"");
                case '\\' -> result.append("\\\\");
                case '\n' -> result.append("\\n");
                case '\r' -> result.append("\\r");
                case '\t' -> result.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        result.append(String.format("\\u%04x", (int) c));
                    } else {
                        result.append(c);
                    }
                }
            }
        }
        return result.append('"').toString();
    }

    /// {@return the key=value lines of a report}
    static Map<String, String> parseReport(String text) {
        var result = new HashMap<String, String>();
        for (var line : text.split("\n")) {
            var equals = line.indexOf('=');
            if (equals > 0) {
                result.put(line.substring(0, equals), line.substring(equals + 1));
            }
        }
        return result;
    }

    /// {@return the number under `key` in a report, `0` when absent or not a number}
    static long number(Map<String, String> report, String key) {
        try {
            return Long.parseLong(report.getOrDefault(key, "0"));
        } catch (NumberFormatException exception) {
            return 0;
        }
    }

    /// {@return a test resource of this package as UTF-8 text}
    static String resource(String name) throws IOException {
        return new String(resourceBytes(name), StandardCharsets.UTF_8);
    }

    /// {@return a test resource of this package}
    static byte[] resourceBytes(String name) throws IOException {
        try (InputStream input = BrowserPage.class.getResourceAsStream(name)) {
            if (input == null) {
                throw new IOException("missing test resource " + name);
            }
            return input.readAllBytes();
        }
    }

    @Override
    public void close() throws IOException {
        try {
            session.close();
        } finally {
            server.close();
        }
    }
}
