package com.github.auties00.parley.it;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/// An external program the codec interop tests check Parley's payload formats against: FFmpeg, which encodes the
/// streams, packetizes and depacketizes them with its own RTP muxer and demuxer and decodes them, and OpenH264's
/// `h264dec`, an H.264 decoder written independently of FFmpeg's.
///
/// A program is found through a system property, then an environment variable, then the `PATH`. A test whose program
/// is missing skips itself, or fails when the run [requires][InteropRequirement#required()] every interop scenario.
/// FFmpeg must also be the release `.github/interop-tools.tsv` pins: another release is treated as a missing one, so
/// the expected results never move with an FFmpeg nobody chose.
enum ExternalTool {
    /// FFmpeg, `parley.test.ffmpeg` or `PARLEY_TEST_FFMPEG`, else `ffmpeg` on the `PATH`.
    FFMPEG("ffmpeg", "parley.test.ffmpeg", "PARLEY_TEST_FFMPEG"),

    /// OpenH264's decoder console, `parley.test.h264dec` or `PARLEY_TEST_H264DEC`, else `h264dec` on the `PATH`.
    H264DEC("h264dec", "parley.test.h264dec", "PARLEY_TEST_H264DEC");

    /// The RTP payload formats FFmpeg was probed for, by encoder, and whether it has them.
    private static final Map<String, Boolean> FFMPEG_FEATURES = new ConcurrentHashMap<>();

    /// The FFmpeg listings, by key.
    private static final Map<String, String> LISTINGS = new ConcurrentHashMap<>();

    /// The longest one program run may take.
    private static final Duration TIMEOUT = Duration.ofMinutes(3);

    /// The file that pins the release of each program, relative to the project directory.
    static final Path PINS = Path.of(".github", "interop-tools.tsv");

    /// The first line `ffmpeg -version` printed, by executable.
    private static final Map<Path, String> VERSION_LINES = new ConcurrentHashMap<>();

    private final String name;
    private final String property;
    private final String variable;

    ExternalTool(String name, String property, String variable) {
        this.name = name;
        this.property = property;
        this.variable = variable;
    }

    /// {@return the executable, from the system property, the environment variable or the `PATH`, or an empty
    /// optional when none names an existing file}
    Optional<Path> locate() {
        var configured = Optional.ofNullable(System.getProperty(property)).filter(value -> !value.isBlank())
                .or(() -> Optional.ofNullable(System.getenv(variable)).filter(value -> !value.isBlank()));
        if (configured.isPresent()) {
            for (var suffix : List.of("", ".exe")) {
                var path = Path.of(configured.get().strip() + suffix);
                if (Files.isRegularFile(path)) {
                    return Optional.of(path);
                }
            }
            return Optional.empty();
        }
        var path = System.getenv("PATH");
        if (path == null) {
            return Optional.empty();
        }
        for (var entry : path.split(File.pathSeparator)) {
            for (var suffix : List.of("", ".exe")) {
                try {
                    var candidate = Path.of(entry, name + suffix);
                    if (Files.isRegularFile(candidate)) {
                        return Optional.of(candidate);
                    }
                } catch (RuntimeException malformed) {
                    // A malformed PATH entry names no program
                }
            }
        }
        return Optional.empty();
    }

    /// {@return the executable, skipping the test (or failing a required run) when it is missing or, for FFmpeg, is
    /// not the pinned release}
    Path require() {
        var executable = locate();
        InteropRequirement.require(executable.isPresent(), name + " is not installed: set " + property + " or "
                + variable + ", or put it on the PATH");
        if (this == FFMPEG) {
            var pinned = pinnedVersion("ffmpeg");
            var line = versionLine(executable.get());
            InteropRequirement.require(isRelease(line, pinned), executable.get() + " is not FFmpeg " + pinned
                    + ", the release " + PINS + " pins: it reports \"" + line + "\"");
        }
        return executable.orElseThrow();
    }

    /// {@return the release `.github/interop-tools.tsv` pins for a program}
    ///
    /// @param tool the program's name in the file's first column
    /// @throws AssertionError if the file names no release for the program
    static String pinnedVersion(String tool) {
        try {
            for (var line : Files.readAllLines(PINS, StandardCharsets.UTF_8)) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t");
                if (columns.length >= 2 && columns[0].equals(tool)) {
                    return columns[1];
                }
            }
        } catch (IOException exception) {
            throw new AssertionError("cannot read " + PINS, exception);
        }
        throw new AssertionError(PINS + " pins no release of " + tool);
    }

    /// {@return whether the first line of `ffmpeg -version` names exactly that release: `ffmpeg version 8.0.1`
    /// followed by a space or the end, so `8.0.10` or a development snapshot is another release}
    ///
    /// @param versionLine the first line of `ffmpeg -version`
    /// @param release     the release, such as `8.0.1`
    static boolean isRelease(String versionLine, String release) {
        var prefix = "ffmpeg version " + release;
        return versionLine.equals(prefix) || versionLine.startsWith(prefix + " ");
    }

    /// {@return the first line `ffmpeg -version` prints for an executable, run once per process, or a description
    /// of the failure}
    private static String versionLine(Path executable) {
        return VERSION_LINES.computeIfAbsent(executable, path -> {
            try {
                var process = new ProcessBuilder(path.toString(), "-hide_banner", "-version").redirectErrorStream(true)
                        .start();
                var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                if (!process.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly().waitFor();
                    return "no answer within " + TIMEOUT;
                }
                return output.lines().findFirst().orElse("").strip();
            } catch (IOException exception) {
                return "could not run: " + exception;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return "interrupted";
            }
        });
    }

    /// Runs the program to completion and fails with its output unless it exits with status zero.
    ///
    /// @param arguments the arguments after the executable
    /// @param log       the file that receives the program's standard output and error
    /// @return the program's output
    String run(List<String> arguments, Path log) throws IOException, InterruptedException {
        var process = start(arguments, log);
        return finish(process, log);
    }

    /// Starts the program, its standard output and error going to `log`.
    ///
    /// @param arguments the arguments after the executable; FFmpeg also gets `-hide_banner -nostdin -v warning -y`
    ///                  first
    /// @param log       the file that receives the program's output
    /// @return the running process
    Process start(List<String> arguments, Path log) throws IOException {
        var command = new ArrayList<String>();
        command.add(require().toString());
        if (this == FFMPEG) {
            command.addAll(List.of("-hide_banner", "-nostdin", "-v", "warning", "-y"));
        }
        command.addAll(arguments);
        return new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
    }

    /// Waits for a process of the program, failing with its output unless it exits with status zero in time.
    ///
    /// @return the program's output
    String finish(Process process, Path log) throws IOException, InterruptedException {
        if (!process.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
            process.destroyForcibly().waitFor();
            fail(name + " did not finish within " + TIMEOUT + ": " + Files.readString(log, StandardCharsets.UTF_8));
        }
        var output = Files.readString(log, StandardCharsets.UTF_8);
        assertEquals(0, process.exitValue(), () -> name + " failed: " + output.strip());
        return output;
    }

    /// Skips the test (or fails a required run) unless FFmpeg has an encoder.
    ///
    /// @param encoder the encoder's FFmpeg name, such as `libvpx-vp9`
    static void requireEncoder(String encoder) throws IOException, InterruptedException {
        var listed = probe("encoders", List.of("-encoders")).contains(" " + encoder + " ");
        InteropRequirement.require(listed, "ffmpeg lacks the " + encoder + " encoder");
    }

    /// Skips the test (or fails a required run) unless FFmpeg has a decoder.
    ///
    /// @param decoder the decoder's FFmpeg name, such as `libvpx`
    static void requireDecoder(String decoder) throws IOException, InterruptedException {
        InteropRequirement.require(hasDecoder(decoder), "ffmpeg lacks the " + decoder + " decoder");
    }

    /// {@return whether FFmpeg has a decoder of that name}
    ///
    /// @param decoder the decoder's FFmpeg name, such as `libaom-av1`
    static boolean hasDecoder(String decoder) throws IOException, InterruptedException {
        return decoders(probe("decoders", List.of("-decoders"))).containsKey(decoder);
    }

    /// {@return the decoder FFmpeg picks for a codec when none is named, or empty when it has none}
    ///
    /// @param codec the codec's FFmpeg name, such as `av1`
    static java.util.Optional<String> defaultDecoder(String codec) throws IOException, InterruptedException {
        return defaultDecoder(probe("decoders", List.of("-decoders")), codec);
    }

    /// {@return the decoder FFmpeg picks for `codec` when none is named, read from the output of `ffmpeg -decoders`:
    /// the first one listed for the codec that is not experimental, else the first experimental one, as
    /// `avcodec_find_decoder` picks it, whose order the listing keeps}
    ///
    /// @param listing the output of `ffmpeg -decoders`
    /// @param codec   the codec's FFmpeg name
    static java.util.Optional<String> defaultDecoder(String listing, String codec) {
        String experimental = null;
        for (var entry : decoders(listing).entrySet()) {
            if (!entry.getValue().codec().equals(codec)) {
                continue;
            }
            if (!entry.getValue().experimental()) {
                return java.util.Optional.of(entry.getKey());
            }
            if (experimental == null) {
                experimental = entry.getKey();
            }
        }
        return java.util.Optional.ofNullable(experimental);
    }

    /// A decoder of an `ffmpeg -decoders` listing.
    ///
    /// @param codec        the codec it decodes
    /// @param experimental whether it is flagged experimental
    record Decoder(String codec, boolean experimental) {
    }

    /// {@return the decoders of an `ffmpeg -decoders` listing by name, in the order listed}
    ///
    /// A line is the six flag characters (`X` fourth for an experimental decoder), the name and a description that
    /// ends in `(codec <name>)` when the decoder's name is not the codec's.
    static java.util.LinkedHashMap<String, Decoder> decoders(String listing) {
        var decoders = new java.util.LinkedHashMap<String, Decoder>();
        var table = false;
        for (var line : listing.lines().toList()) {
            var trimmed = line.strip();
            if (!table) {
                table = trimmed.startsWith("------");
                continue;
            }
            var parts = trimmed.split("\\s+", 3);
            if (parts.length < 2 || parts[0].length() != 6) {
                continue;
            }
            var codec = parts[1];
            if (parts.length == 3) {
                var marker = parts[2].lastIndexOf("(codec ");
                if (marker >= 0 && parts[2].endsWith(")")) {
                    codec = parts[2].substring(marker + "(codec ".length(), parts[2].length() - 1).strip();
                }
            }
            decoders.put(parts[1], new Decoder(codec, parts[0].charAt(3) == 'X'));
        }
        return decoders;
    }

    /// Skips the test (or fails a required run) unless FFmpeg's RTP muxer packetizes a codec: an FFmpeg older than 8.0
    /// has no AV1 payload format. The muxer and the demuxer of a payload format ship in the same release.
    ///
    /// @param encoder an encoder of the codec, which FFmpeg has
    static void requireRtpPayloadFormat(String encoder) throws IOException, InterruptedException {
        var key = "rtp:" + encoder;
        var supported = FFMPEG_FEATURES.get(key);
        if (supported == null) {
            var log = Files.createTempFile("parley-ffmpeg-rtp", ".log");
            try {
                // Port 9 is discard: the probe only needs the muxer to accept the stream
                var process = FFMPEG.start(List.of("-f", "lavfi", "-i", "testsrc2=size=64x64:rate=30", "-frames:v",
                        "1", "-c:v", encoder, "-strict", "experimental", "-f", "rtp", "rtp://127.0.0.1:9"), log);
                if (!process.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly().waitFor();
                }
                supported = process.exitValue() == 0;
            } finally {
                Files.deleteIfExists(log);
            }
            FFMPEG_FEATURES.put(key, supported);
        }
        InteropRequirement.require(supported, "ffmpeg's RTP muxer does not packetize the codec of " + encoder);
    }

    /// {@return the output of an FFmpeg listing, run once per process}
    private static String probe(String key, List<String> arguments) throws IOException, InterruptedException {
        var cached = LISTINGS.get(key);
        if (cached != null) {
            return cached;
        }
        var log = Files.createTempFile("parley-ffmpeg-" + key, ".log");
        try {
            var command = new ArrayList<String>();
            command.add(FFMPEG.require().toString());
            command.add("-hide_banner");
            command.addAll(arguments);
            var process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
            if (!process.waitFor(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                process.destroyForcibly().waitFor();
            }
            var output = Files.readString(log, StandardCharsets.UTF_8);
            LISTINGS.put(key, output);
            return output;
        } finally {
            Files.deleteIfExists(log);
        }
    }

    /// Decodes a stream with FFmpeg into planar 4:2:0 pictures and returns the MD5 of each, in output order.
    ///
    /// @param input   the stream
    /// @param format  the input format FFmpeg is told (`h264` for an Annex B file), or `null` to let it probe
    /// @param decoder the decoder to use, or `null` for FFmpeg's default one of the codec
    /// @param width   the picture width
    /// @param height  the picture height
    /// @return the MD5 of each decoded picture, in hexadecimal
    static List<String> ffmpegDecode(Path input, String format, String decoder, int width, int height)
            throws IOException, InterruptedException {
        var directory = input.toAbsolutePath().getParent();
        var stem = input.getFileName().toString() + "-" + (decoder == null ? "default" : decoder);
        var raw = directory.resolve(stem + ".yuv");
        var arguments = new ArrayList<String>();
        if (format != null) {
            arguments.addAll(List.of("-f", format));
        }
        if (decoder != null) {
            arguments.addAll(List.of("-c:v", decoder));
        }
        arguments.addAll(List.of("-i", input.toString(), "-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt",
                "yuv420p", raw.toString()));
        FFMPEG.run(arguments, directory.resolve(stem + ".log"));
        try {
            return pictureHashes(raw, width, height);
        } finally {
            Files.deleteIfExists(raw);
        }
    }

    /// Decodes an Annex B H.264 stream with OpenH264's `h264dec` and returns the MD5 of each picture.
    ///
    /// @param input  the stream
    /// @param width  the picture width
    /// @param height the picture height
    /// @return the MD5 of each decoded picture, in hexadecimal
    static List<String> openH264Decode(Path input, int width, int height) throws IOException, InterruptedException {
        var directory = input.toAbsolutePath().getParent();
        var raw = directory.resolve(input.getFileName() + "-openh264.yuv");
        H264DEC.run(List.of(input.toString(), raw.toString()), directory.resolve(input.getFileName()
                + "-openh264.log"));
        try {
            return pictureHashes(raw, width, height);
        } finally {
            Files.deleteIfExists(raw);
        }
    }

    /// {@return the MD5 of each planar 4:2:0 picture of a raw file, read one picture at a time}
    ///
    /// @throws AssertionError if the file does not hold a whole number of pictures
    static List<String> pictureHashes(Path raw, int width, int height) throws IOException {
        var pictureSize = width * height * 3 / 2;
        var hashes = new ArrayList<String>();
        var picture = new byte[pictureSize];
        try (InputStream in = Files.newInputStream(raw)) {
            while (true) {
                var read = in.readNBytes(picture, 0, pictureSize);
                if (read == 0) {
                    return hashes;
                }
                assertEquals(pictureSize, read, "the decoded pictures are " + width + "x" + height);
                hashes.add(md5(picture));
            }
        }
    }

    /// {@return the MD5 of bytes, in hexadecimal}
    static String md5(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(data));
        } catch (NoSuchAlgorithmException exception) {
            throw new AssertionError(exception);
        }
    }
}
