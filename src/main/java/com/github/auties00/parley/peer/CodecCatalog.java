package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.H264ProfileLevelId;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.RtcpFeedback;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.StringJoiner;
import java.util.TreeMap;

/// The codecs, header extensions and feedback mechanisms Parley negotiates by default, and the codec equivalence the
/// offer/answer exchange matches codecs by.
///
/// @implNote This implementation offers the formats the payload package packetizes, in the order browsers prefer
/// them, with the feedback mechanisms and format parameters Chrome writes, so its offers read like a browser's and
/// match a browser's answers without parameter renegotiation.
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc6184.html RFC 6184: RTP Payload Format for H.264 Video
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
final class CodecCatalog {
    /// The media type of retransmission streams.
    static final String RTX = "rtx";
    /// The media type of redundant audio or video.
    static final String RED = "red";
    /// The media type of ULPFEC.
    static final String ULPFEC = "ulpfec";
    /// The media type of FlexFEC in the RFC 8627 wire format.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
    static final String FLEXFEC = "flexfec";
    /// The media type of FlexFEC in the draft-03 wire format browsers send.
    static final String FLEXFEC_03 = "flexfec-03";
    /// The media type of DTMF events.
    static final String TELEPHONE_EVENT = "telephone-event";
    /// The media type of comfort noise.
    static final String COMFORT_NOISE = "cn";
    /// The audio media type parameter `a=ptime` carries: the packet duration the receiver prefers, in milliseconds.
    static final String PTIME = "ptime";
    /// The audio media type parameter `a=maxptime` carries: the longest packet the receiver accepts, in milliseconds.
    static final String MAX_PTIME = "maxptime";

    /// The URI of the `sdes:mid` header extension.
    static final URI MID = URI.create("urn:ietf:params:rtp-hdrext:sdes:mid");
    /// The URI of the `sdes:rtp-stream-id` header extension.
    static final URI RTP_STREAM_ID = URI.create("urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id");
    /// The URI of the `sdes:repaired-rtp-stream-id` header extension.
    static final URI REPAIRED_RTP_STREAM_ID = URI.create("urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id");
    /// The URI of the audio level header extension.
    static final URI AUDIO_LEVEL = URI.create("urn:ietf:params:rtp-hdrext:ssrc-audio-level");
    /// The URI of the RFC 6465 audio levels of the contributing sources a mixer mixed.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6465.html RFC 6465: A Real-time Transport Protocol (RTP) Header Extension for Mixer-to-Client Audio Level Indication
    static final URI CSRC_AUDIO_LEVEL = URI.create("urn:ietf:params:rtp-hdrext:csrc-audio-level");
    /// The URI of the absolute send time header extension.
    static final URI ABS_SEND_TIME = URI.create("http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time");
    /// The URI of the transport-wide sequence number header extension.
    static final URI TRANSPORT_WIDE_CC =
            URI.create("http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01");
    /// The URI of the transmission offset header extension.
    static final URI TOFFSET = URI.create("urn:ietf:params:rtp-hdrext:toffset");
    /// The URI of the video orientation header extension.
    static final URI VIDEO_ORIENTATION = URI.create("urn:3gpp:video-orientation");
    /// The URI of the playout delay header extension.
    static final URI PLAYOUT_DELAY = URI.create("http://www.webrtc.org/experiments/rtp-hdrext/playout-delay");
    /// The URI of the video content type header extension.
    static final URI VIDEO_CONTENT_TYPE =
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-content-type");
    /// The URI of the video timing header extension.
    static final URI VIDEO_TIMING = URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-timing");
    /// The URI of the color space header extension.
    static final URI COLOR_SPACE = URI.create("http://www.webrtc.org/experiments/rtp-hdrext/color-space");
    /// The URI of the absolute capture time header extension.
    static final URI ABS_CAPTURE_TIME = URI.create("http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
    /// The URI of the video layers allocation header extension, which tells a selective forwarding unit the layers
    /// a simulcast or SVC sender has active.
    ///
    /// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-layers-allocation00/README.md WebRTC: Video Layers Allocation
    static final URI VIDEO_LAYERS_ALLOCATION =
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00");
    /// The URI of the AV1 dependency descriptor header extension.
    static final URI DEPENDENCY_DESCRIPTOR = URI.create(
            "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension");

    /// The header extensions offered for audio, in offer order.
    private static final List<URI> AUDIO_EXTENSIONS = List.of(AUDIO_LEVEL, CSRC_AUDIO_LEVEL, ABS_SEND_TIME,
            TRANSPORT_WIDE_CC, MID);
    /// The header extensions offered for video, in offer order.
    private static final List<URI> VIDEO_EXTENSIONS = List.of(TOFFSET, ABS_SEND_TIME, VIDEO_ORIENTATION,
            TRANSPORT_WIDE_CC, PLAYOUT_DELAY, VIDEO_CONTENT_TYPE, VIDEO_TIMING, COLOR_SPACE, MID, RTP_STREAM_ID,
            REPAIRED_RTP_STREAM_ID, DEPENDENCY_DESCRIPTOR, VIDEO_LAYERS_ALLOCATION);
    /// The header extensions offered for both kinds, after the others so their ids stay those of a browser's offer:
    /// `abs-capture-time`, which carries the capture time an application sets on a sent frame.
    private static final List<URI> SHARED_EXTENSIONS = List.of(ABS_CAPTURE_TIME);

    /// The payload types browsers give the common codecs, so an offer reads like theirs; others are allocated.
    private static final Map<String, Integer> PREFERRED_PAYLOAD_TYPES = Map.of(
            "audio/opus/48000/2", 111,
            "audio/telephone-event/48000/1", 126,
            "audio/telephone-event/8000/1", 110,
            "audio/red/48000/2", 63,
            "video/vp8/90000/1", 96);

    private CodecCatalog() {
    }

    /// {@return the default codecs, audio then video, in preference order}
    static List<Codec> defaultCodecs() {
        var result = new ArrayList<Codec>();
        result.add(codec("audio/opus", 48000, 2, Map.of("minptime", "10", "useinbandfec", "1")));
        result.add(codec("audio/red", 48000, 2, Map.of()));
        result.add(codec("audio/G722", 8000, 1, Map.of()));
        result.add(codec("audio/PCMU", 8000, 1, Map.of()));
        result.add(codec("audio/PCMA", 8000, 1, Map.of()));
        result.add(codec("audio/telephone-event", 48000, 1, Map.of()));
        result.add(codec("audio/telephone-event", 8000, 1, Map.of()));
        result.add(codec("video/VP8", 90000, 0, Map.of()));
        result.add(codec("video/VP9", 90000, 0, Map.of("profile-id", "0")));
        result.add(codec("video/VP9", 90000, 0, Map.of("profile-id", "2")));
        result.add(codec("video/AV1", 90000, 0, Map.of("level-idx", "5", "profile", "0", "tier", "0")));
        for (var profile : List.of("42001f", "42e01f", "4d001f", "64001f")) {
            for (var mode : List.of("1", "0")) {
                result.add(codec("video/H264", 90000, 0, Map.of("level-asymmetry-allowed", "1",
                        "packetization-mode", mode, "profile-level-id", profile)));
            }
        }
        result.add(codec("video/H265", 90000, 0, Map.of("level-id", "93", "profile-id", "1", "tier-flag", "0",
                "tx-mode", "SRST")));
        result.add(codec("video/rtx", 90000, 0, Map.of()));
        result.add(codec("video/red", 90000, 0, Map.of()));
        result.add(codec("video/ulpfec", 90000, 0, Map.of()));
        result.add(codec("video/flexfec-03", 90000, 0, Map.of("repair-window", "10000000")));
        return List.copyOf(result);
    }

    /// {@return the default header extensions, audio then video, each URI once}
    ///
    /// `video-timing` is left out: it carries the sender's encode and packetization times for libwebrtc's timing
    /// frame diagnostics, which no standard statistic reports, so Parley neither writes nor reads it unless the
    /// application configures it. `toffset` is left out too: Parley paces packets without stamping their offset
    /// from the RTP timestamp, so the id would only be spent, and without it the default set fits the fourteen
    /// one-byte ids.
    static List<RtpHeaderExtensionCapability> defaultHeaderExtensions() {
        var result = new LinkedHashMap<URI, RtpHeaderExtensionCapability>();
        for (var uri : AUDIO_EXTENSIONS) {
            result.put(uri, new RtpHeaderExtensionCapability(uri));
        }
        for (var uri : VIDEO_EXTENSIONS) {
            if (!uri.equals(TOFFSET) && !uri.equals(VIDEO_TIMING) && !uri.equals(VIDEO_LAYERS_ALLOCATION)) {
                result.put(uri, new RtpHeaderExtensionCapability(uri));
            }
        }
        for (var uri : SHARED_EXTENSIONS) {
            result.put(uri, new RtpHeaderExtensionCapability(uri));
        }
        // After abs-capture-time, whose id stays that of a browser's offer
        result.put(VIDEO_LAYERS_ALLOCATION, new RtpHeaderExtensionCapability(VIDEO_LAYERS_ALLOCATION));
        return List.copyOf(result.values());
    }

    /// {@return whether the header extension `uri` applies to media of `kind`}
    static boolean extensionApplies(URI uri, MediaKind kind) {
        if (kind == MediaKind.AUDIO) {
            return AUDIO_EXTENSIONS.contains(uri) || !VIDEO_EXTENSIONS.contains(uri);
        }
        return VIDEO_EXTENSIONS.contains(uri) || !AUDIO_EXTENSIONS.contains(uri);
    }

    /// {@return the header extensions of `capabilities` a transceiver of `kind` negotiates, in order: those that apply
    /// to the kind, without the RTP stream id extensions for audio, which has no simulcast}
    static List<RtpHeaderExtensionCapability> extensionsFor(List<RtpHeaderExtensionCapability> capabilities,
                                                            MediaKind kind) {
        var result = new ArrayList<RtpHeaderExtensionCapability>();
        for (var capability : capabilities) {
            var uri = capability.uri();
            if (!extensionApplies(uri, kind)) {
                continue;
            }
            if (kind == MediaKind.AUDIO && (uri.equals(RTP_STREAM_ID) || uri.equals(REPAIRED_RTP_STREAM_ID))) {
                continue;
            }
            result.add(capability);
        }
        return List.copyOf(result);
    }

    /// {@return a codec with `channels` only when it is positive}
    static Codec codec(String mimeType, int clockRate, int channels, Map<String, String> parameters) {
        return new Codec(mimeType, clockRate, channels > 0 ? OptionalInt.of(channels) : OptionalInt.empty(),
                parameters);
    }

    /// {@return the media kind of a codec, from its media type}
    static MediaKind kindOf(Codec codec) {
        return codec.mimeType().regionMatches(true, 0, "audio/", 0, 6) ? MediaKind.AUDIO : MediaKind.VIDEO;
    }

    /// {@return the lower-case subtype of a codec's media type, such as `opus`}
    static String subtype(Codec codec) {
        var slash = codec.mimeType().indexOf('/');
        return codec.mimeType().substring(slash + 1).toLowerCase(Locale.ROOT);
    }

    /// {@return whether a codec is a retransmission, redundancy or FEC format rather than a media codec}
    static boolean isAuxiliary(Codec codec) {
        return isAuxiliary(subtype(codec));
    }

    /// {@return whether a lower-case media subtype is a retransmission, redundancy or FEC format}
    private static boolean isAuxiliary(String subtype) {
        return subtype.equals(RTX) || subtype.equals(RED) || subtype.equals(ULPFEC) || isFlexfec(subtype);
    }

    /// {@return whether a codec carries media: it is neither a retransmission, redundancy or FEC format, nor RFC 4733
    /// telephone events or RFC 3389 comfort noise, which only accompany a media codec}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    /// @spec https://www.rfc-editor.org/rfc/rfc3389.html RFC 3389: Real-time Transport Protocol (RTP) Payload for Comfort Noise (CN)
    static boolean carriesMedia(Codec codec) {
        var subtype = subtype(codec);
        return !isAuxiliary(subtype) && !subtype.equals(TELEPHONE_EVENT) && !subtype.equals(COMFORT_NOISE);
    }

    /// {@return whether `subtype` is FlexFEC, in the RFC 8627 or the draft-03 wire format}
    static boolean isFlexfec(String subtype) {
        return subtype.equals(FLEXFEC) || subtype.equals(FLEXFEC_03);
    }

    /// {@return the channel count of a codec, `1` when it states none}
    static int channels(Codec codec) {
        return codec.channels().orElse(1);
    }

    /// {@return the format parameter `name` of a codec, ignoring the case of the name}
    static Optional<String> parameter(Codec codec, String name) {
        for (var entry : codec.formatParameters().entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return Optional.of(entry.getValue());
            }
        }
        return Optional.empty();
    }

    /// {@return the key that identifies a codec configuration for payload type allocation: the media type, clock
    /// rate, channels and the parameters that make two configurations different codecs}
    static String key(Codec codec) {
        var joiner = new StringJoiner("/");
        joiner.add(codec.mimeType().toLowerCase(Locale.ROOT)).add(Integer.toString(codec.clockRate()))
                .add(Integer.toString(channels(codec)));
        switch (subtype(codec)) {
            case "h264" -> joiner.add(h264Profile(codec)).add(parameter(codec, "packetization-mode").orElse("0"));
            case "vp9" -> joiner.add(parameter(codec, "profile-id").orElse("0"));
            case "av1" -> joiner.add(parameter(codec, "profile").orElse("0"));
            case "h265" -> joiner.add(parameter(codec, "profile-id").orElse("1"))
                    .add(parameter(codec, "tier-flag").orElse("0"));
            case FLEXFEC, FLEXFEC_03 -> joiner.add(parameter(codec, "repair-window").orElse(""));
            default -> {
            }
        }
        return joiner.toString();
    }

    /// {@return the payload type browsers give `codec`, when there is one}
    static OptionalInt preferredPayloadType(Codec codec) {
        var key = codec.mimeType().toLowerCase(Locale.ROOT) + "/" + codec.clockRate() + "/" + channels(codec);
        var preferred = PREFERRED_PAYLOAD_TYPES.get(key);
        if (preferred != null) {
            return OptionalInt.of(preferred);
        }
        return staticPayloadType(codec);
    }

    /// {@return the RFC 3551 static payload type of `codec`, when it has one}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    static OptionalInt staticPayloadType(Codec codec) {
        if (codec.clockRate() != 8000 || channels(codec) != 1) {
            return OptionalInt.empty();
        }
        return switch (subtype(codec)) {
            case "pcmu" -> OptionalInt.of(0);
            case "pcma" -> OptionalInt.of(8);
            case "g722" -> OptionalInt.of(9);
            case "cn" -> OptionalInt.of(13);
            default -> OptionalInt.empty();
        };
    }

    /// {@return whether two codecs are the same codec for negotiation, by [Codec#matches(Codec)]}
    ///
    /// Negotiation and the public API share that one definition, so a codec the application sees matching a
    /// capability is the one an offer or answer pairs with it.
    static boolean matches(Codec a, Codec b) {
        return a.matches(b);
    }

    /// {@return the profile of an H.264 codec as [Codec#matches(Codec)] compares it: the
    /// [H264ProfileLevelId.Profile] name of its `profile-level-id` ([H264ProfileLevelId#DEFAULT] when it has none),
    /// or the lower-case parameter prefixed by `unknown:` when the value names no profile Parley knows}
    static String h264Profile(Codec codec) {
        return H264ProfileLevelId.of(codec.formatParameters())
                .map(id -> id.profile().name())
                .orElseGet(() -> "unknown:" + parameter(codec, "profile-level-id").orElse("").toLowerCase(Locale.ROOT));
    }

    /// {@return the codec an answer declares for an offered codec that `local` matched: the offered media type, clock
    /// rate and channels with the local format parameters, except those both sides must use alike}
    ///
    /// A codec's format parameters state what its declaring side receives (Opus `stereo`, `maxplaybackrate`,
    /// `useinbandfec`, `usedtx`, `maxaveragebitrate`, `cbr`) or how it sends (`sprop-stereo`,
    /// `sprop-maxcapturerate`, H.264 `sprop-parameter-sets`), so the answer writes Parley's own. The parameters that
    /// identify the bitstream come from the offer: H.264 `packetization-mode`, H.265 `profile-space`, `profile-id`,
    /// `tier-flag` and `tx-mode`, VP9 `profile-id` and AV1 `profile`. The H.264 level is the local one when both
    /// sides allow level asymmetry, else the lower of the two; the H.265 `level-id` is the lower of the two.
    ///
    /// @param local   the local codec that matched, by [#matches(Codec, Codec)]
    /// @param offered the offered codec
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html#section-7.1 RFC 7587 section 7.1: SDP Offer/Answer Considerations
    /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-8.2.2 RFC 6184 section 8.2.2: Usage with the SDP Offer/Answer Model
    /// @spec https://www.rfc-editor.org/rfc/rfc7798.html RFC 7798: RTP Payload Format for High Efficiency Video Coding (HEVC)
    static Codec answerCodec(Codec local, Codec offered) {
        var parameters = new LinkedHashMap<>(local.formatParameters());
        switch (subtype(offered)) {
            case "h264" -> {
                copyParameter(parameters, offered, "packetization-mode");
                h264AnswerProfileLevelId(local, offered).ifPresent(id -> parameters.put("profile-level-id", id));
            }
            case "h265" -> {
                for (var name : List.of("profile-space", "profile-id", "tier-flag", "tx-mode")) {
                    copyParameter(parameters, offered, name);
                }
                var mine = parameter(local, "level-id").flatMap(CodecCatalog::integer);
                var theirs = parameter(offered, "level-id").flatMap(CodecCatalog::integer);
                if (mine.isPresent() && theirs.isPresent()) {
                    parameters.put("level-id", Integer.toString(Math.min(mine.get(), theirs.get())));
                }
            }
            case "vp9" -> copyParameter(parameters, offered, "profile-id");
            case "av1" -> copyParameter(parameters, offered, "profile");
            default -> {
            }
        }
        return new Codec(offered.mimeType(), offered.clockRate(), offered.channels(), parameters);
    }

    /// Sets parameter `name` of `parameters` to the value `offered` gives it, or removes it when `offered` has none.
    private static void copyParameter(Map<String, String> parameters, Codec offered, String name) {
        var value = offered.formatParameters().get(name);
        if (value == null) {
            parameters.remove(name);
        } else {
            parameters.put(name, value);
        }
    }

    /// {@return the `profile-level-id` an H.264 answer writes: the local value when both codecs set
    /// `level-asymmetry-allowed=1`, else whichever of the two names the lower level; an empty optional when either
    /// value is malformed, leaving the local one}
    private static Optional<String> h264AnswerProfileLevelId(Codec local, Codec offered) {
        var mine = H264ProfileLevelId.of(local.formatParameters());
        var theirs = H264ProfileLevelId.of(offered.formatParameters());
        if (mine.isEmpty() || theirs.isEmpty()) {
            return Optional.empty();
        }
        var localText = parameter(local, "profile-level-id").orElse(mine.get().toString());
        var asymmetric = parameter(local, "level-asymmetry-allowed").equals(Optional.of("1"))
                && parameter(offered, "level-asymmetry-allowed").equals(Optional.of("1"));
        if (asymmetric || mine.get().level().compareTo(theirs.get().level()) <= 0) {
            return Optional.of(localText);
        }
        return Optional.of(parameter(offered, "profile-level-id").orElse(theirs.get().toString()));
    }

    /// {@return the decimal integer `text` holds, or an empty optional when it holds none}
    private static Optional<Integer> integer(String text) {
        try {
            return Optional.of(Integer.parseInt(text.strip()));
        } catch (NumberFormatException exception) {
            return Optional.empty();
        }
    }

    /// {@return the feedback mechanisms Parley supports for a codec, in the order browsers write them}
    static List<RtcpFeedback> feedback(Codec codec) {
        if (isAuxiliary(codec) || subtype(codec).equals(TELEPHONE_EVENT)) {
            return List.of();
        }
        if (kindOf(codec) == MediaKind.AUDIO) {
            return subtype(codec).equals("opus") ? List.of(fb("transport-cc", null)) : List.of();
        }
        return List.of(fb("goog-remb", null), fb("transport-cc", null), fb("ccm", "fir"), fb("nack", null),
                fb("nack", "pli"));
    }

    /// The section-wide feedback mechanism that asks for RFC 8888 congestion control feedback,
    /// `a=rtcp-fb:* ack ccfb`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    static final RtcpFeedback CCFB = new RtcpFeedback("ack", Optional.of("ccfb"));

    /// The transport-wide congestion control feedback mechanism, `a=rtcp-fb:<pt> transport-cc`.
    static final RtcpFeedback TRANSPORT_CC = new RtcpFeedback("transport-cc", Optional.empty());

    /// The receiver estimated maximum bitrate feedback mechanism, `a=rtcp-fb:<pt> goog-remb`.
    static final RtcpFeedback GOOG_REMB = new RtcpFeedback("goog-remb", Optional.empty());

    /// {@return a feedback mechanism, `parameter` absent when `null`}
    static RtcpFeedback fb(String type, String parameter) {
        return new RtcpFeedback(type, Optional.ofNullable(parameter));
    }

    /// {@return the `a=fmtp` text of a codec: its parameters sorted by name, a parameter with an empty name written as
    /// its bare value, or an empty optional when it has none}
    ///
    /// The [#PTIME] and [#MAX_PTIME] parameters of an audio codec are left out: SDP carries them as the section's
    /// `a=ptime` and `a=maxptime` attributes.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html#section-7 RFC 7587 section 7: Mapping to SDP Parameters
    static Optional<String> fmtpLine(Codec codec) {
        var sorted = new TreeMap<String, String>(codec.formatParameters());
        if (kindOf(codec) == MediaKind.AUDIO) {
            sorted.remove(PTIME);
            sorted.remove(MAX_PTIME);
        }
        if (sorted.isEmpty()) {
            return Optional.empty();
        }
        var joiner = new StringJoiner(";");
        sorted.forEach((name, value) -> joiner.add(name.isEmpty() ? value : value.isEmpty() ? name : name + "=" + value));
        return Optional.of(joiner.toString());
    }

    /// {@return the codecs of `kind` in `codecs`, in order}
    static List<Codec> ofKind(List<Codec> codecs, MediaKind kind) {
        Objects.requireNonNull(kind);
        return codecs.stream().filter(codec -> kindOf(codec) == kind).toList();
    }

    /// {@return an unmodifiable copy of a parameter map that keeps its order}
    static Map<String, String> orderedCopy(Map<String, String> map) {
        return Collections.unmodifiableMap(new LinkedHashMap<>(map));
    }
}
