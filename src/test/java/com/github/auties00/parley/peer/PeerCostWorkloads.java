package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.harness.cost.CostWorkload;
import com.github.auties00.parley.media.MediaKind;

import java.util.ArrayList;
import java.util.List;

/// The cost workloads of the peer connection, over a [CostBackend] that costs nothing: remote descriptions of growing size and shape,
/// and local offers, answers and data channels of growing count. The units of each are counted from the input built
/// (the `m=` lines, the description's lines, the transceivers), never taken from the requested size.
public final class PeerCostWorkloads {
    /// The fingerprint of every generated description: 32 bytes, as `sha-256` has.
    private static final String FINGERPRINT = "AB:".repeat(31) + "AB";

    private PeerCostWorkloads() {
        throw new AssertionError();
    }

    private static PeerConnection peer() {
        return CostBackend.connection();
    }

    /// {@return the steps that apply `sdp` as a remote offer to a fresh connection and answer it}
    private static CostWorkload.Run answering(String sdp, long units) {
        var b = peer();
        var answer = new JsepDescription[1];
        return new CostWorkload.Run(units, List.of(
                new CostWorkload.Step("setRemoteDescription", () -> b.setRemoteDescription(
                        JsepDescription.offer(sdp))),
                new CostWorkload.Step("createAnswer", () -> answer[0] = b.createAnswer()),
                new CostWorkload.Step("setLocalDescription", () -> b.setLocalDescription(answer[0]))),
                () -> b.close());
    }

    /// {@return how many lines of `sdp` start with `prefix`}
    private static long count(String sdp, String prefix) {
        return sdp.lines().filter(line -> line.startsWith(prefix)).count();
    }

    /// {@return the lines of `sdp`}
    private static long lines(String sdp) {
        return sdp.lines().count();
    }

    /// {@return the session part of an offer, with a BUNDLE group of the mids `0` to `sections - 1`}
    private static StringBuilder session(int sections) {
        var builder = new StringBuilder("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=group:BUNDLE");
        for (var index = 0; index < sections; index++) {
            builder.append(' ').append(index);
        }
        return builder.append("\r\n");
    }

    /// {@return the transport lines a section of an offer carries}
    private static String transport(int index) {
        return "a=ice-ufrag:abcd" + index + "\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 "
                + FINGERPRINT + "\r\na=setup:actpass\r\n";
    }

    /// A bundled offer of `size` audio sections, each with its own transport attributes (RFC 8843 section 7.2).
    public static final class BundledSections implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session(size);
            for (var index = 0; index < size; index++) {
                builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n").append(transport(index))
                        .append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                        .append("a=rtpmap:111 opus/48000/2\r\n");
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "m="));
        }
    }

    /// A bundled offer of `size` audio sections in the tagged form (RFC 8843 section 7.2): only the first carries the
    /// transport attributes, the others are `a=bundle-only` with port zero.
    public static final class TaggedSections implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session(size);
            for (var index = 0; index < size; index++) {
                if (index == 0) {
                    builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n").append(transport(0));
                } else {
                    builder.append("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n");
                }
                builder.append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                        .append("a=rtpmap:111 opus/48000/2\r\n");
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "m="));
        }
    }

    /// An offer of `size` bundled sections and 40 unknown attribute lines per section, all at the session level:
    /// every per-section lookup that falls back to the session level must not read them all again.
    public static final class SessionLevelLines implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var sdp = filler(size, true);
            return answering(sdp, lines(sdp));
        }
    }

    /// The offer of [SessionLevelLines] with the same unknown lines spread over the sections.
    public static final class SectionLevelLines implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var sdp = filler(size, false);
            return answering(sdp, lines(sdp));
        }
    }

    /// {@return a bundled offer of `sections` audio sections with 40 unknown lines per section, at the session level
    /// or in the sections}
    private static String filler(int sections, boolean sessionLevel) {
        var perSection = 40;
        var builder = session(sections).append(transport(0));
        if (sessionLevel) {
            for (var line = 0; line < sections * perSection; line++) {
                builder.append("a=x-filler").append(line).append("\r\n");
            }
        }
        for (var index = 0; index < sections; index++) {
            builder.append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:").append(index)
                    .append("\r\na=rtcp-mux\r\na=sendrecv\r\na=rtpmap:111 opus/48000/2\r\n");
            if (!sessionLevel) {
                for (var line = 0; line < perSection; line++) {
                    builder.append("a=x-filler").append(index * perSection + line).append("\r\n");
                }
            }
        }
        return builder.toString();
    }

    /// An offer of 16 bundled video sections with `size` payload types each, every one with its `rtpmap`, `fmtp`
    /// and three `rtcp-fb` lines, and an RTX payload type per codec past the first half.
    public static final class Codecs implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var sections = 16;
            var builder = session(sections);
            for (var index = 0; index < sections; index++) {
                builder.append("m=video 9 UDP/TLS/RTP/SAVPF");
                for (var codec = 0; codec < size; codec++) {
                    builder.append(' ').append(96 + codec);
                }
                builder.append("\r\nc=IN IP4 0.0.0.0\r\n").append(transport(index)).append("a=mid:").append(index)
                        .append("\r\na=sendrecv\r\na=rtcp-mux\r\n");
                for (var codec = 0; codec < size; codec++) {
                    var pt = 96 + codec;
                    builder.append("a=rtpmap:").append(pt).append(" VP8/90000\r\n")
                            .append("a=rtcp-fb:").append(pt).append(" nack\r\n")
                            .append("a=rtcp-fb:").append(pt).append(" nack pli\r\n")
                            .append("a=rtcp-fb:").append(pt).append(" ccm fir\r\n")
                            .append("a=fmtp:").append(pt).append(" max-fr=30\r\n");
                }
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=rtpmap:"));
        }
    }

    /// An offer of 16 bundled video sections with `size` source lines each: `size / 2` SSRCs, each with its `cname`
    /// and `msid` line, paired by `ssrc-group:FID` lines.
    public static final class Ssrcs implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var sections = 16;
            var builder = session(sections);
            var ssrc = 1000L;
            for (var index = 0; index < sections; index++) {
                builder.append("m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\n").append(transport(index))
                        .append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                        .append("a=rtpmap:96 VP8/90000\r\na=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n")
                        .append("a=msid:stream").append(index).append(" track").append(index).append("\r\n");
                for (var pair = 0; pair < size / 4; pair++) {
                    var media = ssrc++;
                    var repair = ssrc++;
                    builder.append("a=ssrc-group:FID ").append(media).append(' ').append(repair).append("\r\n");
                    for (var source : new long[]{media, repair}) {
                        builder.append("a=ssrc:").append(source).append(" cname:c").append(index).append("\r\n")
                                .append("a=ssrc:").append(source).append(" msid:stream").append(index)
                                .append(" track").append(index).append("\r\n");
                    }
                }
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=ssrc"));
        }
    }

    /// An offer of one bundled audio section with `size` host candidates.
    public static final class Candidates implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session(1).append("m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n")
                    .append(transport(0)).append("a=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\n")
                    .append("a=rtpmap:111 opus/48000/2\r\n");
            for (var index = 0; index < size; index++) {
                builder.append("a=candidate:").append(index).append(" 1 udp ").append(2_000_000_000L - index)
                        .append(" 10.").append(index >> 16 & 0xFF).append('.').append(index >> 8 & 0xFF).append('.')
                        .append(index & 0xFF).append(' ').append(10_000 + index % 50_000).append(" typ host\r\n");
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=candidate:"));
        }
    }

    /// A connection with `size` audio transceivers creating and applying its offer.
    public static final class LocalOffer implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var a = peer();
            var offer = new JsepDescription[1];
            return new Run(size, List.of(
                    new Step("addTransceivers", () -> {
                        for (var index = 0; index < size; index++) {
                            a.addTransceiver(MediaKind.AUDIO);
                        }
                    }),
                    new Step("createOffer", () -> offer[0] = a.createOffer()),
                    new Step("setLocalDescription", () -> a.setLocalDescription(offer[0]))),
                    () -> a.close());
        }
    }

    /// A whole exchange between two connections, the offerer with `size` transceivers, audio and video in turn.
    public static final class Negotiation implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var a = peer();
            var b = peer();
            for (var index = 0; index < size; index++) {
                a.addTransceiver(index % 2 == 0 ? MediaKind.AUDIO : MediaKind.VIDEO);
            }
            var offer = new JsepDescription[1];
            var answer = new JsepDescription[1];
            // the units are the addTransceiver calls made, counted from the input, not read back from the connection
            return new Run(size, List.of(
                    new Step("offererCreateOffer", () -> offer[0] = a.createOffer()),
                    new Step("offererSetLocal", () -> a.setLocalDescription(offer[0])),
                    new Step("answererSetRemote", () -> b.setRemoteDescription(offer[0])),
                    new Step("answererCreateAnswer", () -> answer[0] = b.createAnswer()),
                    new Step("answererSetLocal", () -> b.setLocalDescription(answer[0])),
                    new Step("offererSetRemote", () -> a.setRemoteDescription(answer[0]))),
                    () -> {
                        a.close();
                        b.close();
                    });
        }
    }

    /// A connection opening `size` data channels, then offering them.
    public static final class DataChannels implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var a = peer();
            var channels = new ArrayList<Object>();
            return new Run(size, List.of(
                    new Step("createDataChannels", () -> {
                        for (var index = 0; index < size; index++) {
                            channels.add(a.createDataChannel("c" + index, DataChannelInit.reliable()));
                        }
                    }),
                    new Step("createOffer", () -> a.createOffer())),
                    () -> a.close());
        }
    }

    /// An offer of one video section with `size` header extensions (RFC 8285 section 5), `a=extmap-allow-mixed` so
    /// every id from 1 to 255 may be used (section 4.1.2), each with a URI of its own.
    public static final class Extmaps implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session(1).append("a=extmap-allow-mixed\r\n")
                    .append("m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n").append(transport(0))
                    .append("a=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\n");
            for (var index = 0; index < size; index++) {
                builder.append("a=extmap:").append(index + 1).append(" urn:example:parley:extension:").append(index)
                        .append("\r\n");
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=extmap:"));
        }
    }

    /// A bundled offer of 32 video sections in the tagged form and `size` header extensions at the session level,
    /// which every section takes (RFC 8285 section 5): each section's work is linear in them, so the whole is too.
    public static final class SessionExtmaps implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var sections = 32;
            var builder = session(sections).append("a=extmap-allow-mixed\r\n");
            for (var index = 0; index < size; index++) {
                builder.append("a=extmap:").append(index + 1).append(" urn:example:parley:extension:").append(index)
                        .append("\r\n");
            }
            for (var index = 0; index < sections; index++) {
                if (index == 0) {
                    builder.append("m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n").append(transport(0));
                } else {
                    builder.append("m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n");
                }
                builder.append("a=mid:").append(index).append("\r\na=sendrecv\r\na=rtcp-mux\r\n")
                        .append("a=rtpmap:96 VP8/90000\r\n");
            }
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=extmap:"));
        }
    }

    /// An offer of one video section sending `size` simulcast streams (RFC 8853 section 5.1), each an `a=rid` line
    /// (RFC 8851 section 4) named in `a=simulcast`; the answer receives at most the layers its bound allows.
    public static final class Rids implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var builder = session(1).append("m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n")
                    .append(transport(0)).append("a=mid:0\r\na=sendonly\r\na=rtcp-mux\r\n")
                    .append("a=rtpmap:96 VP8/90000\r\n")
                    .append("a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\r\n");
            var names = new ArrayList<String>();
            for (var index = 0; index < size; index++) {
                builder.append("a=rid:r").append(index).append(" send\r\n");
                names.add("r" + index);
            }
            builder.append("a=simulcast:send ").append(String.join(";", names)).append("\r\n");
            var sdp = builder.toString();
            return answering(sdp, count(sdp, "a=rid:"));
        }
    }

    /// A connection with `size` local tracks, each on a transceiver of its own, whose statistics are read: one media
    /// source object per track (W3C webrtc-stats section 8.9). The backend reports no stream of its own, so this
    /// measures the connection's part of `getStats`.
    public static final class StatsSources implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var a = peer();
            for (var index = 0; index < size; index++) {
                a.addTrack(index % 2 == 0 ? LocalTrack.audio("a" + index) : LocalTrack.video("v" + index),
                        List.of("s"));
            }
            return new Run(size, List.of(new Step("getStats", a::getStats)), () -> a.close());
        }
    }
}
