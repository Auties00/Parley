package com.github.auties00.parley.harness.cost;

import com.github.auties00.parley.sdp.SessionDescription;

import java.util.List;

/// The cost workloads of the session description model (RFC 8866), through its public API: parsing a description,
/// encoding it back and reading every typed attribute, for descriptions of growing sections and of growing attribute
/// lines in one section or at the session level.
public final class SdpCostWorkloads {
    private SdpCostWorkloads() {
        throw new AssertionError();
    }

    /// {@return the steps over the description `sdp`, whose units are its lines}
    private static CostWorkload.Run steps(String sdp) {
        var parsed = new SessionDescription[1];
        return new CostWorkload.Run(sdp.lines().count(), List.of(
                new CostWorkload.Step("parse", () -> parsed[0] = SessionDescription.parse(sdp)),
                new CostWorkload.Step("encode", () -> parsed[0].encode()),
                new CostWorkload.Step("typedAttributes", () -> {
                    parsed[0].typedAttributes();
                    for (var section : parsed[0].media()) {
                        section.typedAttributes();
                    }
                })));
    }

    /// {@return the session part of a description}
    private static StringBuilder session() {
        return new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n");
    }

    /// {@return the lines of a video section with mid `index`, its transport and two codecs with feedback}
    private static String section(int index) {
        return "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:abcd" + index
                + "\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 " + "AB:".repeat(31) + "AB\r\n"
                + "a=setup:actpass\r\na=mid:" + index + "\r\na=sendrecv\r\na=rtcp-mux\r\na=rtcp-rsize\r\n"
                + "a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\na=rtcp-fb:96 goog-remb\r\n"
                + "a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n"
                + "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\n"
                + "a=ssrc-group:FID " + (2 * index + 1) + " " + (2 * index + 2) + "\r\n"
                + "a=ssrc:" + (2 * index + 1) + " cname:c\r\na=ssrc:" + (2 * index + 2) + " cname:c\r\n";
    }

    /// A description of `size` video sections.
    public static final class Sections implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session();
            for (var index = 0; index < size; index++) {
                builder.append(section(index));
            }
            return steps(builder.toString());
        }
    }

    /// A description of one video section with `size` more lines of typed attributes, in turn feedback, source and
    /// candidate lines.
    public static final class SectionAttributes implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session().append(section(0));
            for (var index = 0; index < size; index++) {
                switch (index % 3) {
                    case 0 -> builder.append("a=rtcp-fb:96 x-feedback").append(index).append("\r\n");
                    case 1 -> builder.append("a=ssrc:").append(1000 + index).append(" cname:c").append(index)
                            .append("\r\n");
                    default -> builder.append("a=candidate:").append(index).append(" 1 udp ")
                            .append(2_000_000_000L - index).append(" 10.0.").append(index >> 8 & 0xFF).append('.')
                            .append(index & 0xFF).append(' ').append(10_000 + index % 50_000).append(" typ host\r\n");
                }
            }
            return steps(builder.toString());
        }
    }

    /// A description of one video section and `size` unknown attribute lines at the session level.
    public static final class SessionAttributes implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session();
            for (var index = 0; index < size; index++) {
                builder.append("a=x-filler").append(index).append("\r\n");
            }
            return steps(builder.append(section(0)).toString());
        }
    }
}
