package com.github.auties00.parley.harness.sdp;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/// The session descriptions captured from real browsers (`captured/index.tsv` and the files it lists), written by
/// `it.SdpCaptureTest` and the interop scenarios through `it.SdpCaptures`.
public final class CapturedSdp {
    private static final String ROOT = "/com/github/auties00/parley/harness/sdp/captured/";

    private CapturedSdp() {
    }

    /// One capture.
    ///
    /// @param file      the file, relative to the capture directory
    /// @param browser   the browser's name
    /// @param userAgent the browser's user agent when it was captured
    /// @param scenario  the scenario that produced it
    /// @param sha256    the SHA-256 the index records for the file
    /// @param sdp       the description, as captured; `null` when the file is missing
    public record Capture(String file, String browser, String userAgent, String scenario, String sha256, String sdp) {
        /// {@return whether the file is there and its SHA-256 is the one the index records}
        public boolean intact() {
            return sdp != null && digest(sdp).equals(sha256);
        }

        /// {@return whether the description is an offer, by the scenario that captured it}
        public boolean isOffer() {
            var name = scenario.toLowerCase(java.util.Locale.ROOT);
            return name.contains(".offer") || name.contains(".reoffer");
        }

        @Override
        public String toString() {
            return file;
        }
    }

    /// {@return every capture the index lists, in index order}
    public static List<Capture> load() {
        var index = text("index.tsv");
        var captures = new ArrayList<Capture>();
        if (index == null) {
            return captures;
        }
        for (var line : index.split("\n")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            var columns = line.split("\t");
            if (columns.length != 5) {
                throw new IllegalStateException("malformed capture index line: " + line);
            }
            captures.add(new Capture(columns[0], columns[1], columns[2], columns[3], columns[4].strip(),
                    text(columns[0])));
        }
        return List.copyOf(captures);
    }

    private static String text(String name) {
        try (InputStream input = CapturedSdp.class.getResourceAsStream(ROOT + name)) {
            return input == null ? null : new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    static String digest(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
