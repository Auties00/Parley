package com.github.auties00.parley.it;

import com.github.auties00.parley.dtls.DtlsVersion;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/// A browser the interop tests drive: where its executable is configured, how it is started on a page with a fresh
/// profile, and how it is stopped and cleaned up.
///
/// A browser is configured by a system property `parley.<name>` or an environment variable `PARLEY_<NAME>` naming
/// its executable (Safari: `safaridriver`); a test against a browser that is not configured skips itself.
sealed interface Browser permits Browser.Chrome, Browser.Firefox, Browser.Safari {
    /// How long a browser gets to exit, and its profile to be deleted, when a test ends.
    Duration EXIT_WAIT = Duration.ofSeconds(10);

    /// {@return the lowercase name, also the JUnit tag of its tests and the name the page greets with}
    String name();

    /// {@return the configured executable, if one is configured and exists}
    default Optional<Path> executable() {
        var property = "parley." + name();
        var variable = "PARLEY_" + name().toUpperCase(Locale.ROOT);
        return Optional.ofNullable(System.getProperty(property))
                .or(() -> Optional.ofNullable(System.getenv(variable)))
                .filter(value -> !value.isBlank())
                .map(Path::of)
                .filter(Files::isRegularFile);
    }

    /// {@return whether the browser can be restricted to one DTLS version}
    boolean forcesDtlsVersion();

    /// {@return whether the browser has fake camera and microphone devices; without them the page draws its video
    /// on a canvas and generates its audio with WebAudio}
    boolean fakeDevices();

    /// {@return whether the browser encodes and decodes H.264 in both packetization modes}
    default boolean hasH264() {
        return true;
    }

    /// {@return whether the browser must offer Opus in RED (RFC 2198) for sending and receiving, so a required run
    /// fails rather than skips when it does not}
    default boolean hasOpusRed() {
        return false;
    }

    /// {@return whether the browser must receive flexfec-03 when launched with the field trials that advertise it, so
    /// a required run fails rather than skips when it does not}
    default boolean receivesFlexfec03() {
        return false;
    }

    /// {@return whether the browser must offer the video layers allocation header extension once the page turns it
    /// on, so a required run fails rather than skips when it does not}
    default boolean offersLayersAllocation() {
        return false;
    }

    /// Starts the browser on `url`.
    ///
    /// @param executable the executable from [#executable()]
    /// @param url        the page
    /// @param options    how the browser is set up
    /// @return the running browser, which the caller closes
    Session launch(Path executable, String url, LaunchOptions options) throws IOException;

    /// {@return every browser the interop tests know}
    static List<Browser> all() {
        return List.of(new Chrome(), new Firefox(), new Safari());
    }

    /// How a browser is set up for one test.
    ///
    /// @param dtls     the only DTLS version the browser may negotiate, or an empty optional for its defaults;
    ///                 ignored unless [Browser#forcesDtlsVersion()]
    /// @param loopback whether the browser accepts loopback addresses in ICE, such as the relayed address the test
    ///                 TURN server allocates on 127.0.0.1 (Firefox rejects such an Allocate response otherwise);
    ///                 ignored by a browser that accepts them anyway
    /// @param mdns     whether the browser hides its host candidates behind mDNS names, its default for a page
    ///                 without camera or microphone access; the other scenarios turn it off, so their host
    ///                 candidates are plain addresses
    /// @param fieldTrials  the WebRTC field trials to enable, such as `WebRTC-FlexFEC-03`; ignored by a browser that
    ///                     has none
    record LaunchOptions(Optional<DtlsVersion> dtls, boolean loopback, boolean mdns, List<String> fieldTrials) {
        /// The browser's defaults, with host candidates as plain addresses.
        static final LaunchOptions DEFAULT = new LaunchOptions(Optional.empty(), false, false);

        /// Copies the field trials.
        public LaunchOptions {
            fieldTrials = List.copyOf(fieldTrials);
        }

        /// Creates options that enable no field trial.
        LaunchOptions(Optional<DtlsVersion> dtls, boolean loopback, boolean mdns) {
            this(dtls, loopback, mdns, List.of());
        }

        /// {@return these options with `trials` enabled as well}
        LaunchOptions withFieldTrials(String... trials) {
            var all = new ArrayList<>(fieldTrials);
            all.addAll(List.of(trials));
            return new LaunchOptions(dtls, loopback, mdns, all);
        }
    }

    /// A running browser.
    interface Session extends AutoCloseable {
        /// {@return the end of the browser's own log, for a failure message}
        String diagnostics();

        /// Stops the browser and deletes its profile; never throws.
        @Override
        void close();
    }

    /// Headless Chrome (Chrome for Testing in CI): fake media devices granted without a prompt, host candidates
    /// with plain addresses instead of mDNS names unless [LaunchOptions#mdns()], autoplay allowed, and no sandbox, which CI containers and some
    /// Windows directories do not permit. DTLS 1.3 is forced with a field trial; Parley's restriction to 1.2 is
    /// what makes the other case negotiate 1.2.
    record Chrome() implements Browser {
        @Override
        public String name() {
            return "chrome";
        }

        /// Chrome offers `audio/red` without a field trial.
        @Override
        public boolean hasOpusRed() {
            return true;
        }

        /// Chrome receives flexfec-03 under the `WebRTC-FlexFEC-03-Advertised` field trial.
        @Override
        public boolean receivesFlexfec03() {
            return true;
        }

        /// Chrome offers `video-layers-allocation00` once `setHeaderExtensionsToNegotiate` turns it on.
        @Override
        public boolean offersLayersAllocation() {
            return true;
        }

        @Override
        public boolean forcesDtlsVersion() {
            return true;
        }

        @Override
        public boolean fakeDevices() {
            return true;
        }

        @Override
        public Session launch(Path executable, String url, LaunchOptions options) throws IOException {
            var profile = Files.createTempDirectory(temporaryDirectory(), "parley-chrome-");
            var command = new ArrayList<>(List.of(executable.toString(),
                    "--headless=new",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--user-data-dir=" + profile,
                    "--autoplay-policy=no-user-gesture-required"));
            if (options.mdns()) {
                // Chrome shows a page that may use the camera and microphone its plain addresses, and the fake
                // prompt grants that permission up front, so the hidden host candidates need it off
            } else {
                command.addAll(List.of("--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
                        "--disable-features=WebRtcHideLocalIpsWithMdns"));
            }
            var trials = new ArrayList<>(options.fieldTrials());
            if (options.dtls().equals(Optional.of(DtlsVersion.DTLS_1_3))) {
                trials.add("WebRTC-ForceDtls13");
            }
            if (!trials.isEmpty()) {
                // Chrome takes one --force-fieldtrials switch, each trial as name/group/
                command.add("--force-fieldtrials=" + trials.stream().map(trial -> trial + "/Enabled/")
                        .collect(java.util.stream.Collectors.joining()));
            }
            command.add(url);
            return ProcessSession.start(command, profile, Map.of());
        }
    }

    /// Headless Firefox with a fresh profile whose `user.js` turns on the fake media devices without a permission
    /// prompt, keeps host candidates as plain addresses unless [LaunchOptions#mdns()], allows autoplay, and turns off
    /// first-run pages, telemetry and updates. A DTLS version is forced with `media.peerconnection.dtls.version.min` and `.max` (TLS version
    /// numbers: 771 for DTLS 1.2, 772 for DTLS 1.3).
    ///
    /// Firefox encodes H.264, and decodes it in packetization mode 0, only with the OpenH264 plugin, which a fresh
    /// profile downloads from the network some time after it starts. The tests use a local copy instead: the system
    /// property `parley.firefox.openh264` or the environment variable `PARLEY_FIREFOX_OPENH264` names the plugin's
    /// version directory (`gmp-gmpopenh264/<version>`, holding `gmpopenh264.info` and the library), which Firefox
    /// loads through `MOZ_GMP_PATH`; without it the H.264 scenarios skip on Firefox.
    record Firefox() implements Browser {
        @Override
        public String name() {
            return "firefox";
        }

        @Override
        public boolean forcesDtlsVersion() {
            return true;
        }

        @Override
        public boolean fakeDevices() {
            return true;
        }

        /// {@return the configured OpenH264 plugin directory, if it exists}
        Optional<Path> openH264() {
            return Optional.ofNullable(System.getProperty("parley.firefox.openh264"))
                    .or(() -> Optional.ofNullable(System.getenv("PARLEY_FIREFOX_OPENH264")))
                    .filter(value -> !value.isBlank())
                    .map(Path::of)
                    .filter(path -> Files.isRegularFile(path.resolve("gmpopenh264.info")));
        }

        @Override
        public boolean hasH264() {
            return openH264().isPresent();
        }

        @Override
        public Session launch(Path executable, String url, LaunchOptions options) throws IOException {
            var profile = Files.createTempDirectory(temporaryDirectory(), "parley-firefox-");
            var prefs = new ArrayList<>(List.of(
                    "media.navigator.streams.fake", "true",
                    "media.navigator.permission.disabled", "true",
                    "media.peerconnection.ice.obfuscate_host_addresses", Boolean.toString(options.mdns()),
                    "media.autoplay.default", "0",
                    "media.autoplay.blocking_policy", "0",
                    "browser.shell.checkDefaultBrowser", "false",
                    "browser.startup.homepage_override.mstone", "\"ignore\"",
                    "browser.aboutwelcome.enabled", "false",
                    "startup.homepage_welcome_url", "\"about:blank\"",
                    "datareporting.policy.dataSubmissionEnabled", "false",
                    "datareporting.healthreport.uploadEnabled", "false",
                    "toolkit.telemetry.enabled", "false",
                    "toolkit.telemetry.unified", "false",
                    "app.update.disabledForTesting", "true",
                    "app.update.auto", "false",
                    "app.normandy.enabled", "false",
                    "extensions.update.enabled", "false",
                    "browser.safebrowsing.malware.enabled", "false",
                    "browser.safebrowsing.phishing.enabled", "false",
                    "network.captive-portal-service.enabled", "false",
                    "network.connectivity-service.enabled", "false",
                    "dom.disable_open_during_load", "false",
                    "media.gmp-manager.updateEnabled", "false",
                    "media.peerconnection.ice.loopback", Boolean.toString(options.loopback())));
            options.dtls().ifPresent(version -> {
                var number = version == DtlsVersion.DTLS_1_3 ? "772" : "771";
                prefs.addAll(List.of("media.peerconnection.dtls.version.min", number,
                        "media.peerconnection.dtls.version.max", number));
            });
            var userJs = new StringBuilder();
            for (var index = 0; index < prefs.size(); index += 2) {
                userJs.append("user_pref(\"").append(prefs.get(index)).append("\", ").append(prefs.get(index + 1))
                        .append(");\n");
            }
            Files.writeString(profile.resolve("user.js"), userJs);
            var environment = openH264().map(path -> Map.of("MOZ_GMP_PATH", path.toString())).orElse(Map.of());
            return ProcessSession.start(List.of(executable.toString(), "--headless", "--no-remote",
                    "--profile", profile.toString(), url), profile, environment);
        }
    }

    /// Safari, driven through `safaridriver` with W3C WebDriver over plain HTTP (macOS only, after
    /// `safaridriver --enable`). Safari has no fake media devices and no way to force a DTLS version, so the page
    /// generates its media and the DTLS 1.3 cases skip.
    record Safari() implements Browser {
        /// The session id in a WebDriver new-session response.
        private static final Pattern SESSION_ID = Pattern.compile("\"sessionId\"\\s*:\\s*\"([^\"]+)\"");

        @Override
        public String name() {
            return "safari";
        }

        @Override
        public boolean forcesDtlsVersion() {
            return false;
        }

        @Override
        public boolean fakeDevices() {
            return false;
        }

        @Override
        public Session launch(Path executable, String url, LaunchOptions options) throws IOException {
            var port = freePort();
            var log = Files.createTempFile(temporaryDirectory(), "parley-safaridriver-", ".log");
            var driver = new ProcessBuilder(executable.toString(), "--port", Integer.toString(port))
                    .redirectErrorStream(true)
                    .redirectOutput(log.toFile())
                    .start();
            var client = new WebDriverClient(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
            try {
                client.awaitReady(Duration.ofSeconds(20));
                var created = client.request("POST", "/session",
                        "{\"capabilities\":{\"alwaysMatch\":{\"browserName\":\"safari\"}}}");
                var matcher = SESSION_ID.matcher(created);
                if (!matcher.find()) {
                    throw new IOException("safaridriver did not create a session: " + created);
                }
                var session = matcher.group(1);
                client.request("POST", "/session/" + session + "/url",
                        "{\"url\":\"" + url.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
                return new WebDriverSession(client, session, driver, log);
            } catch (IOException | RuntimeException exception) {
                driver.destroyForcibly();
                throw exception;
            } catch (InterruptedException exception) {
                driver.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("interrupted while starting safaridriver", exception);
            }
        }

        /// {@return a loopback port nothing listens on right now}
        private static int freePort() throws IOException {
            try (var probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                return probe.getLocalPort();
            }
        }
    }

    /// A browser started as a process with its own profile directory, its output written to `browser.log` there.
    ///
    /// @param process the browser process
    /// @param profile the profile directory, deleted on close
    /// @param log     the browser's output
    record ProcessSession(Process process, Path profile, Path log) implements Session {
        /// {@return the process running `command` with `environment` added, its output in a log next to (not
        /// inside) `profile`}
        static ProcessSession start(List<String> command, Path profile, Map<String, String> environment)
                throws IOException {
            var log = Files.createTempFile(profile.getParent(), profile.getFileName() + "-", ".log");
            var builder = new ProcessBuilder(command);
            builder.environment().putAll(environment);
            var process = builder
                    .redirectErrorStream(true)
                    .redirectOutput(log.toFile())
                    .start();
            return new ProcessSession(process, profile, log);
        }

        @Override
        public String diagnostics() {
            return "browser log " + log + ": " + tail(log, 40);
        }

        @Override
        public void close() {
            process.descendants().forEach(ProcessHandle::destroyForcibly);
            process.destroyForcibly();
            try {
                process.waitFor(EXIT_WAIT.toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
            deleteQuietly(profile);
            deleteQuietly(log);
        }
    }

    /// A Safari window owned by a WebDriver session.
    ///
    /// @param client  the WebDriver endpoint
    /// @param session the WebDriver session id
    /// @param driver  the `safaridriver` process
    /// @param log     the driver's output
    record WebDriverSession(WebDriverClient client, String session, Process driver, Path log) implements Session {
        @Override
        public String diagnostics() {
            return "safaridriver log " + log + ": " + tail(log, 40);
        }

        @Override
        public void close() {
            try {
                client.request("DELETE", "/session/" + session, "");
            } catch (IOException | RuntimeException exception) {
                // the driver may already be gone; it is stopped below either way
            }
            driver.destroy();
            try {
                if (!driver.waitFor(EXIT_WAIT.toMillis(), TimeUnit.MILLISECONDS)) {
                    driver.destroyForcibly();
                }
            } catch (InterruptedException exception) {
                driver.destroyForcibly();
                Thread.currentThread().interrupt();
            }
            deleteQuietly(log);
        }
    }

    /// {@return the directory `java.io.tmpdir` names now; the JDK's own temporary-file methods read it once, before
    /// a build tool may have set it}
    static Path temporaryDirectory() {
        return Path.of(System.getProperty("java.io.tmpdir"));
    }

    /// {@return the last `lines` lines of `file`, or a note when it cannot be read}
    static String tail(Path file, int lines) {
        try {
            var all = Files.readAllLines(file, StandardCharsets.ISO_8859_1);
            return String.join("\n", all.subList(Math.max(0, all.size() - lines), all.size()));
        } catch (IOException exception) {
            return "(unreadable: " + exception + ")";
        }
    }

    /// Deletes a file or a directory tree, ignoring what cannot be deleted: a browser may hold files for a moment
    /// after it exits, and a leftover temporary profile is harmless.
    static void deleteQuietly(Path directory) {
        try (var paths = Files.walk(directory)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException exception) {
                    // ignored, see above
                }
            });
        } catch (IOException | UncheckedIOException exception) {
            // ignored, see above
        }
    }
}
