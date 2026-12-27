package com.github.auties00.parley.payload;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzRun;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

/// The fuzz targets of the RTP payload formats: each depacketizer reads the packets of one incoming stream and
/// assembles their frames (`tools/fuzz/README.md`).
///
/// An input is parts separated by the packet marker: the first is the `a=fmtp` value of the stream's codec, which
/// the remote description carries; each later part is one whole RTP packet, read with header extensions at the ids
/// of [#CONFIG]. Every packet whose payload the depacketizer accepts joins the frame it starts, continues or ends,
/// and a frame is assembled when its last packet arrives, from the packets since the last frame ended; a frame whose
/// first packet was lost is assembled too, which the depacketizer must refuse with its checked exception.
class PayloadFuzzTargets {
    /// The header extension ids the depacketizers read: audio level 1, dependency descriptor 2, absolute capture
    /// time 3, playout delay 4, video orientation 5, color space 6, video content type 7.
    static final DepacketizerConfig CONFIG = new DepacketizerConfig(OptionalInt.of(1), OptionalInt.of(2),
            OptionalInt.of(3), OptionalInt.of(4), OptionalInt.of(5), OptionalInt.of(6), OptionalInt.of(7));

    @FuzzTest
    void h264(byte[] data) throws Exception {
        video(data, "H264", 90_000, "H264");
    }

    @FuzzTest
    void h265(byte[] data) throws Exception {
        video(data, "H265", 90_000, "H265");
    }

    @FuzzTest
    void vp8(byte[] data) throws Exception {
        video(data, "VP8", 90_000, "Vp8");
    }

    @FuzzTest
    void vp9(byte[] data) throws Exception {
        video(data, "VP9", 90_000, "Vp9");
    }

    @FuzzTest
    void av1(byte[] data) throws Exception {
        video(data, "AV1", 90_000, "Av1");
    }

    @FuzzTest
    void genericVideo(byte[] data) throws Exception {
        video(data, "x-custom", 90_000, "Generic");
    }

    /// The audio formats: the first byte chooses Opus, PCMU, PCMA, G.722, `telephone-event` (RFC 4733) or comfort
    /// noise (RFC 3389). An accepted `telephone-event` payload must hold the events of its four-byte blocks, read
    /// here from RFC 4733 section 2.3.
    @FuzzTest
    void audio(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var choice = input.choice(6);
        var parts = input.packets();
        var mime = switch (choice) {
            case 0 -> "audio/opus";
            case 1 -> "audio/PCMU";
            case 2 -> "audio/PCMA";
            case 3 -> "audio/G722";
            case 4 -> "audio/telephone-event";
            default -> "audio/CN";
        };
        var codec = codec(run, mime, choice == 0 ? 48_000 : 8_000, choice == 0 ? OptionalInt.of(2) : OptionalInt.empty(),
                parts.getFirst());
        if (codec == null) {
            return;
        }
        var kind = switch (choice) {
            case 0 -> "Opus";
            case 1 -> "Pcmu";
            case 2 -> "Pcma";
            case 3 -> "G722";
            case 4 -> "TelephoneEvent";
            default -> "ComfortNoise";
        };
        var format = PayloadFormat.of(codec);
        var depacketizer = format.depacketizer(CONFIG);
        for (var part : parts.subList(1, parts.size())) {
            var packet = run.value("RTP", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(part)));
            if (packet.isEmpty()) {
                continue;
            }
            var payload = new byte[packet.get().payloadLength()];
            packet.get().payload().duplicate().get(payload);
            if (choice == 4) {
                telephoneEvents(run, payload);
            } else if (choice == 5) {
                run.value("comfort noise", PayloadFormatException.class, () -> ComfortNoise.parse(ByteBuffer.wrap(payload)));
            } else if (choice == 1) {
                run.require(G711.decodeMuLaw(payload).length == payload.length, () -> "a G.711 sample per byte");
            } else if (choice == 2) {
                run.require(G711.decodeALaw(payload).length == payload.length, () -> "a G.711 sample per byte");
            } else if (choice == 0) {
                OpusFormat.isDtx(ByteBuffer.wrap(payload));
            }
            var parsed = run.value("parse", PayloadFormatException.class, () -> depacketizer.parse(packet.get()));
            if (parsed.isEmpty()) {
                continue;
            }
            var frame = run.value("assemble", PayloadFormatException.class, () -> depacketizer.assemble(List.of(parsed.get())));
            if (frame.isPresent()) {
                run.require(frame.get().rtpTimestamp() == packet.get().timestamp(), () -> "a frame at RTP timestamp "
                        + frame.get().rtpTimestamp() + " from a packet at " + packet.get().timestamp());
                run.output(kind);
            }
        }
    }

    /// Reads the event blocks of a `telephone-event` payload and requires the fields of RFC 4733 section 2.3: event
    /// (8 bits), E (1), R (1), volume (6), duration (16).
    private static void telephoneEvents(FuzzRun run, byte[] payload) throws Exception {
        var events = run.value("telephone-event", PayloadFormatException.class,
                () -> TelephoneEvent.parseAll(ByteBuffer.wrap(payload)));
        if (events.isEmpty()) {
            return;
        }
        run.require(events.get().size() * 4 == payload.length, () -> events.get().size() + " events in "
                + payload.length + " bytes of four-byte blocks");
        for (var i = 0; i < events.get().size(); i++) {
            var event = events.get().get(i);
            var at = 4 * i;
            run.require(event.event() == (payload[at] & 0xFF) && event.end() == ((payload[at + 1] & 0x80) != 0)
                            && event.volume() == (payload[at + 1] & 0x3F)
                            && event.duration() == ((payload[at + 2] & 0xFF) << 8 | payload[at + 3] & 0xFF),
                    () -> "an event that is not its block (RFC 4733 section 2.3): " + event);
        }
    }

    /// Reads the packets of one video stream and assembles every frame from its first to its last packet.
    private static void video(byte[] data, String name, int clockRate, String kind) throws Exception {
        var run = Fuzz.start(PayloadFuzzTargets.class.getSimpleName() + "." + target(kind));
        var parts = FuzzBytes.split(data);
        var codec = codec(run, "video/" + name, clockRate, OptionalInt.empty(), parts.getFirst());
        if (codec == null) {
            return;
        }
        var format = PayloadFormat.of(codec);
        var depacketizer = format.depacketizer(CONFIG);
        var frame = new ArrayList<ParsedPacket>();
        for (var part : parts.subList(1, parts.size())) {
            var packet = run.value("RTP", RtpFormatException.class, () -> RtpPacket.parse(ByteBuffer.wrap(part)));
            if (packet.isEmpty()) {
                continue;
            }
            var parsed = run.value("parse", PayloadFormatException.class, () -> depacketizer.parse(packet.get()));
            if (parsed.isEmpty()) {
                continue;
            }
            var current = parsed.get().copy();
            // a frame starts where the payload says so, after the packet that ended the last one, or at a new
            // timestamp, as a receiver delimits them for a format whose payload marks no start (RFC 6184 section 5.1)
            if (current.frameStart() || !frame.isEmpty()
                    && frame.getLast().packet().timestamp() != current.packet().timestamp()) {
                frame.clear();
            }
            frame.add(current);
            if (current.frameEnd()) {
                var packets = List.copyOf(frame);
                frame.clear();
                var assembled = run.value("assemble", PayloadFormatException.class, () -> depacketizer.assemble(packets));
                if (assembled.isPresent()) {
                    run.require(assembled.get().rtpTimestamp() == packets.getFirst().packet().timestamp(),
                            () -> "a frame at RTP timestamp " + assembled.get().rtpTimestamp() + " from packets at "
                                    + packets.getFirst().packet().timestamp());
                    assembled.get().toByteArray();
                    run.output(kind);
                }
            }
        }
    }

    /// {@return the codec of a stream whose `a=fmtp` value is `fmtp`, or `null` when the codec model refuses the
    /// parameters}
    ///
    /// `Codec` documents [IllegalArgumentException] for parameters it refuses, which the target accepts as a
    /// rejection only through the row `Codec.formatParameters:IllegalArgumentException` of `fuzz-differences.tsv`,
    /// so the owner decides whether an unchecked refusal of remote parameters is right.
    private static Codec codec(FuzzRun run, String mime, int clockRate, OptionalInt channels, byte[] fmtp)
            throws Exception {
        var text = new String(fmtp, StandardCharsets.UTF_8);
        if (text.indexOf('\r') >= 0 || text.indexOf('\n') >= 0) {
            run.inapplicable("an a=fmtp value with a line break, which no SDP line holds");
            return null;
        }
        return run.documented("codec", "Codec.formatParameters:IllegalArgumentException",
                IllegalArgumentException.class,
                () -> new Codec(mime, clockRate, channels, Codec.parseFormatParameters(text))).orElse(null);
    }

    /// {@return the target method of an output kind}
    private static String target(String kind) {
        return switch (kind) {
            case "H264" -> "h264";
            case "H265" -> "h265";
            case "Vp8" -> "vp8";
            case "Vp9" -> "vp9";
            case "Av1" -> "av1";
            default -> "genericVideo";
        };
    }


    /// {@return the seeds: for each video format a frame Parley's packetizer splits into several packets, for H.265
    /// also with the decoding order numbers of `sprop-max-don-diff`, and for each audio format one packet, with the
    /// event and comfort noise payloads laid out by RFC 4733 section 2.3 and RFC 3389 section 3}
    static FuzzSeeds seeds() {
        var data = new byte[3000];
        for (var i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 31 + 7);
        }
        var seeds = new FuzzSeeds();
        // packetization mode 0 sends one NAL unit per packet, so its frame fits one packet
        videoSeed(seeds, "h264", "H264", "", FuzzSeeds.concat(FuzzSeeds.hex("0000000141"),
                java.util.Arrays.copyOf(data, 900)), null);
        videoSeed(seeds, "h264", "H264", "packetization-mode=1", FuzzSeeds.concat(FuzzSeeds.hex("0000000165"), data), null);
        videoSeed(seeds, "h265", "H265", "", FuzzSeeds.concat(FuzzSeeds.hex("000000010201"), data), null);
        // RFC 7798 section 4.4.1: with sprop-max-don-diff above zero a single NAL unit packet carries the DONL after
        // its payload header; two TRAIL_R NAL units of one picture, decoding order numbers 0 and 1
        seeds.add("h265", "donl-single-nal-units.bin", FuzzBytes.join(List.of(FuzzSeeds.utf8("sprop-max-don-diff=2"),
                FuzzSeeds.bytes(TestPackets.packet(96, false, 100, 3000, ByteBuffer.wrap(FuzzSeeds.hex("0201 0000 aabbccdd"))).buffer()),
                FuzzSeeds.bytes(TestPackets.packet(96, true, 101, 3000, ByteBuffer.wrap(FuzzSeeds.hex("0201 0001 eeff0011"))).buffer()))));
        var vp8 = data.clone();
        vp8[0] = 0x10;
        videoSeed(seeds, "vp8", "VP8", "", vp8, null);
        videoSeed(seeds, "vp9", "VP9", "", data, com.github.auties00.parley.media.Vp9FrameMetadata.ofFlexible(false, List.of()));
        // one frame OBU (AV1 section 5.3: type 6, with its size field) of the 3000 bytes, the size in LEB128
        videoSeed(seeds, "av1", "AV1", "", FuzzSeeds.concat(FuzzSeeds.hex("32b817"), data),
                com.github.auties00.parley.media.Av1FrameMetadata.none());
        videoSeed(seeds, "genericVideo", "x-custom", "", data, null);
        audioSeed(seeds, 0, "Opus", "minptime=10;useinbandfec=1", FuzzSeeds.hex("78 0102030405060708"));
        audioSeed(seeds, 1, "Pcmu", "", java.util.Arrays.copyOf(data, 160));
        audioSeed(seeds, 2, "Pcma", "", java.util.Arrays.copyOf(data, 160));
        audioSeed(seeds, 3, "G722", "", java.util.Arrays.copyOf(data, 160));
        // event 1, end bit, volume 10, duration 160; then a second block
        audioSeed(seeds, 4, "TelephoneEvent", "0-15", FuzzSeeds.hex("018a00a0 0b0a0140"));
        // noise level 40 and two reflection coefficients
        audioSeed(seeds, 5, "ComfortNoise", "", FuzzSeeds.hex("28 4080"));
        return seeds;
    }

    private static void videoSeed(FuzzSeeds seeds, String method, String name, String fmtp, byte[] frame, Object metadata) {
        var codec = new Codec("video/" + name, 90_000, OptionalInt.empty(), Codec.parseFormatParameters(fmtp));
        var encoded = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), 3000, true);
        if (metadata instanceof com.github.auties00.parley.media.FrameMetadata value) {
            encoded = encoded.withMetadata(value);
        }
        var payloads = PayloadFormat.of(codec).packetizer(new PacketizerConfig(1000, false)).packetize(encoded);
        var parts = new ArrayList<byte[]>();
        parts.add(FuzzSeeds.utf8(fmtp));
        for (var packet : TestPackets.packets(payloads, 96, 100, 3000)) {
            parts.add(fixedPictureId(method, FuzzSeeds.bytes(packet.buffer())));
        }
        seeds.add(method, "valid-" + kindOf(method) + (fmtp.isEmpty() ? "" : "-" + fmtp.replaceAll("[^a-z0-9]", "")) + ".bin",
                FuzzBytes.join(parts));
        if (fmtp.isEmpty() && parts.size() > 2) {
            // the frame without its first packet: a frame whose start is lost
            seeds.add(method, "frame-without-start.bin", FuzzBytes.join(List.of(parts.get(0), parts.get(2))));
        }
    }

    /// {@return `packet` with the picture ID of its VP8 (RFC 7741 section 4.2) or VP9 (RFC 9628 section 4.2)
    /// payload descriptor set to `0x2345`, so the seed is the same bytes in every run: the packetizer starts its
    /// picture IDs at a random value}
    private static byte[] fixedPictureId(String method, byte[] packet) {
        if (!method.equals("vp8") && !method.equals("vp9")) {
            return packet;
        }
        var at = 12 + 4 * (packet[0] & 0x0F);
        if ((packet[0] & 0x10) != 0) {
            at += 4 + 4 * ((packet[at + 2] & 0xFF) << 8 | packet[at + 3] & 0xFF);
        }
        int id;
        if (method.equals("vp8")) {
            // X bit, then the I bit of the extension byte
            if ((packet[at] & 0x80) == 0 || (packet[at + 1] & 0x80) == 0) {
                return packet;
            }
            id = at + 2;
        } else {
            // the I bit of the first byte
            if ((packet[at] & 0x80) == 0) {
                return packet;
            }
            id = at + 1;
        }
        if ((packet[id] & 0x80) != 0) {
            packet[id] = (byte) (0x80 | 0x23);
            packet[id + 1] = 0x45;
        } else {
            packet[id] = 0x45;
        }
        return packet;
    }

    private static void audioSeed(FuzzSeeds seeds, int choice, String kind, String fmtp, byte[] payload) {
        var packet = TestPackets.packet(0, true, 7, 160, ByteBuffer.wrap(payload));
        seeds.add("audio", "valid-" + kind + ".bin", FuzzSeeds.concat(FuzzSeeds.u8(choice),
                FuzzBytes.join(List.of(FuzzSeeds.utf8(fmtp), FuzzSeeds.bytes(packet.buffer())))));
    }

    /// {@return the output kind of a video target}
    private static String kindOf(String method) {
        return switch (method) {
            case "h264" -> "H264";
            case "h265" -> "H265";
            case "vp8" -> "Vp8";
            case "vp9" -> "Vp9";
            case "av1" -> "Av1";
            default -> "Generic";
        };
    }
}
