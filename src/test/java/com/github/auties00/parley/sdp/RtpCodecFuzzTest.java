package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Fuzzes `RtpCodec.of(MediaDescription)` against a straightforward reading of the format list, and bounds its cost on
/// a section a hostile peer inflates with repeated formats and attribute lines.
@DisplayName("RtpCodec.of on hostile sections")
class RtpCodecFuzzTest {
    /// {@return what the first `a=name` line of `payloadType` carries after it, the reading the method must match}
    private static Optional<String> first(MediaDescription section, String name, int payloadType) {
        var prefix = payloadType + " ";
        for (var value : section.attributes(name)) {
            if (value.startsWith(prefix)) {
                return Optional.of(value.substring(prefix.length()).trim());
            }
        }
        return Optional.empty();
    }

    /// {@return the formats of a section read one by one, each payload type once}
    private static List<RtpCodec> reference(MediaDescription section) {
        var result = new ArrayList<RtpCodec>();
        var seen = new HashSet<Integer>();
        for (var format : section.formats()) {
            int payloadType;
            try {
                payloadType = Integer.parseInt(format);
            } catch (NumberFormatException exception) {
                continue;
            }
            if (payloadType < 0 || payloadType > 127 || !seen.add(payloadType)) {
                continue;
            }
            var fmtp = first(section, "fmtp", payloadType).map(com.github.auties00.parley.media.Codec::parseFormatParameters).orElse(Map.of());
            var rtpmap = first(section, "rtpmap", payloadType);
            if (rtpmap.isPresent()) {
                var encoding = rtpmap.get().split("/");
                if (encoding.length == 0) {
                    continue;
                }
                try {
                    var clock = encoding.length > 1 ? Integer.parseInt(encoding[1].trim()) : 8000;
                    var channels = encoding.length > 2 ? OptionalInt.of(Integer.parseInt(encoding[2].trim()))
                            : OptionalInt.empty();
                    result.add(new RtpCodec(payloadType, encoding[0].trim(), clock, channels, fmtp));
                } catch (IllegalArgumentException exception) {
                    // skipped, as the method skips it
                }
            } else if (payloadType == 0) {
                result.add(new RtpCodec(0, "PCMU", 8000, OptionalInt.empty(), fmtp));
            } else if (payloadType == 8) {
                result.add(new RtpCodec(8, "PCMA", 8000, OptionalInt.empty(), fmtp));
            } else if (payloadType == 9) {
                result.add(new RtpCodec(9, "G722", 8000, OptionalInt.empty(), fmtp));
            }
        }
        return result;
    }

    @Test
    @DisplayName("reads random sections as the format-by-format reading does, duplicates and bad lines included")
    void matchesReference() throws SdpFormatException {
        var random = FuzzInputs.random(8866);
        var names = List.of("opus/48000/2", "VP8/90000", "H264/90000", "rtx/90000", "PCMU/8000", "x/y", "/", "a/1/0",
                "telephone-event/8000", "red/48000/2");
        for (var round = 0; round < FuzzInputs.iterations(3_000); round++) {
            var formats = new ArrayList<String>();
            var formatCount = 1 + random.nextInt(8);
            for (var index = 0; index < formatCount; index++) {
                formats.add(random.nextInt(10) == 0 ? "x" + index : Integer.toString(random.nextInt(12) * 11 % 130));
            }
            var sdp = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF ")
                    .append(String.join(" ", formats)).append("\r\n");
            var lineCount = random.nextInt(12);
            for (var index = 0; index < lineCount; index++) {
                var payloadType = random.nextInt(12) * 11 % 130;
                switch (random.nextInt(4)) {
                    case 0 -> sdp.append("a=rtpmap:").append(payloadType).append(' ')
                            .append(names.get(random.nextInt(names.size()))).append("\r\n");
                    case 1 -> sdp.append("a=fmtp:").append(payloadType).append(" minptime=")
                            .append(random.nextInt(30)).append(";useinbandfec=1\r\n");
                    case 2 -> sdp.append("a=rtpmap:").append(payloadType).append("\r\n");
                    default -> sdp.append("a=fmtp:").append(payloadType).append("  apt=").append(payloadType)
                            .append("\r\n");
                }
            }
            var section = SessionDescription.parse(sdp.toString()).media().getFirst();
            assertEquals(reference(section), RtpCodec.of(section), sdp.toString());
        }
    }

    @Test
    @Timeout(value = 5, unit = TimeUnit.SECONDS)
    @DisplayName("reads a section of 50,000 repeated formats and 50,000 lines in linear time")
    void repeatedFormats() throws SdpFormatException {
        var count = 50_000;
        var sdp = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF");
        for (var index = 0; index < count; index++) {
            sdp.append(" 96");
        }
        sdp.append("\r\na=rtpmap:96 opus/48000/2\r\n");
        for (var index = 0; index < count; index++) {
            sdp.append("a=x-filler:").append(index).append("\r\n");
        }
        var section = SessionDescription.parse(sdp.toString()).media().getFirst();
        var codecs = RtpCodec.of(section);
        assertEquals(List.of(new RtpCodec(96, "opus", 48000, OptionalInt.of(2), Map.of())), codecs);
    }

    @Test
    @DisplayName("parses any a=fmtp value into parameters a Codec takes, never throwing")
    void formatParameters() throws SdpFormatException {
        var random = FuzzInputs.random(4855);
        var tokens = List.of("a", "A", "apt", "APT", "=", ";", " ", "1", "0-15", "111/111", "profile-id", "PROFILE-ID",
                "x=", "=y", ";;", "minptime=10");
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var value = new StringBuilder();
            for (var count = random.nextInt(8); count >= 0; count--) {
                value.append(tokens.get(random.nextInt(tokens.size())));
            }
            var parsed = com.github.auties00.parley.media.Codec.parseFormatParameters(value.toString());
            var names = new HashSet<String>();
            for (var name : parsed.keySet()) {
                assertEquals(name.toLowerCase(java.util.Locale.ROOT), name, "names in lower case: " + value);
                names.add(name);
            }
            assertEquals(parsed.size(), names.size());
            // The SDP view and the codec model take the result as is
            var section = new MediaDescription("audio", 9, "UDP/TLS/RTP/SAVPF", List.of("111"), List.of(
                    SdpLine.attribute("rtpmap", "111 opus/48000/2"), SdpLine.attribute("fmtp", "111 " + value)));
            for (var codec : RtpCodec.of(section)) {
                codec.toParameters();
            }
        }
    }
}
