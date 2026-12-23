package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.payload.DtmfToneSequence;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.transport.RtpTransport;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.parley.transport.TransportAssembly;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Queue;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Compiles the examples of the documentation: each region below repeats, line for line, the `{@snippet}` of a main
/// source file inside a method that declares the names the example takes as given, so an example that no longer
/// compiles against the API fails the test build, and one edited without its copy here fails the test.
@DisplayName("documentation snippets")
class DocumentationSnippetsTest {
    private static final Path MAIN = Path.of("src", "main", "java", "com", "github", "auties00", "parley");
    private static final Path SELF = Path.of("src", "test", "java", "com", "github", "auties00", "parley", "peer",
            "DocumentationSnippetsTest.java");

    @ParameterizedTest(name = "{0}")
    @CsvSource({
            "jitter/AudioPlayout.java, audio-playout",
            "stats/StatsReport.java, stats-round-trip",
            "payload/DtmfToneSequence.java, dtmf-packets",
            "payload/PayloadFormat.java, payload-format",
            "rtp/session/RtpSession.java, rtp-session",
            "transport/SrtpTransport.java, srtp-transport",
            "peer/LocalForwardedTrack.java, forwarded-track",
            "transport/TransportAssembly.java, transport-assembly",
            "net/Scheduler.java, shared-scheduler"
    })
    @DisplayName("repeats each snippet in a region that compiles")
    void matches(String source, String region) throws IOException {
        var snippet = snippet(MAIN.resolve(source));
        assertFalse(snippet.isEmpty(), "no snippet in " + source);
        assertEquals(snippet, region(region), "the snippet of " + source + " differs from its compiled copy");
    }

    /// {@return the lines of the first Java snippet of a source file, without the comment markers and their common
    /// indentation}
    private static List<String> snippet(Path file) throws IOException {
        var lines = Files.readAllLines(file);
        var body = new ArrayList<String>();
        var depth = 0;
        var inside = false;
        for (var line : lines) {
            var text = line.strip();
            if (!text.startsWith("///")) {
                if (inside) {
                    break;
                }
                continue;
            }
            text = text.substring(3);
            if (!inside) {
                if (text.contains("{@snippet lang = java :")) {
                    inside = true;
                    depth = 1;
                }
                continue;
            }
            for (var character : text.toCharArray()) {
                depth += character == '{' ? 1 : character == '}' ? -1 : 0;
            }
            if (depth == 0) {
                break;
            }
            body.add(text);
        }
        return dedent(body);
    }

    /// {@return the lines of a region of this file, without their common indentation}
    private static List<String> region(String name) throws IOException {
        var body = new ArrayList<String>();
        var inside = false;
        for (var line : Files.readAllLines(SELF)) {
            if (line.strip().equals("// @start region=" + name)) {
                inside = true;
            } else if (inside && line.strip().equals("// @end")) {
                break;
            } else if (inside) {
                body.add(line);
            }
        }
        return dedent(body);
    }

    private static List<String> dedent(List<String> lines) {
        var indent = lines.stream().filter(line -> !line.isBlank())
                .mapToInt(line -> line.length() - line.stripLeading().length()).min().orElse(0);
        return lines.stream().map(line -> line.isBlank() ? "" : line.substring(indent).stripTrailing()).toList();
    }

    /// A sound card, for the audio playout example.
    interface Speaker {
        void play(short[] samples);
    }

    /// An audio decoder, for the audio playout example.
    interface Decoder {
        short[] decode(ByteBuffer frame);

        short[] conceal(Duration duration);
    }

    static short[] comfortNoise(Duration duration) {
        return new short[0];
    }

    static void sleepUntil(Instant instant) {
    }

    static void audioPlayout(AudioPlayoutBuffer buffer, Speaker speaker, Decoder decoder)
            throws InterruptedException {
        var running = true;
        // @start region=audio-playout
        while (running) {
            switch (buffer.next()) {
                case AudioPlayout.Frame(var frame, var duration) -> speaker.play(decoder.decode(frame.data()));
                case AudioPlayout.Missing(var timestamp, var duration, _) -> speaker.play(decoder.conceal(duration));
                case AudioPlayout.Silence(var duration) -> speaker.play(comfortNoise(duration));
            }
        }
        // @end
    }

    static void statsRoundTrip(PeerConnection peerConnection) {
        // @start region=stats-round-trip
        var report = peerConnection.getStats();
        for (var outbound : report.all(OutboundRtpStreamStats.class)) {
            var remote = outbound.remoteId().flatMap(id -> report.get(id, RemoteInboundRtpStreamStats.class));
            remote.ifPresent(stats -> stats.roundTripTime()
                    .ifPresent(rtt -> System.out.println(outbound.rid() + " rtt " + rtt)));
        }
        // @end
    }

    static void dtmfPackets(RtpSendStream sendStream, int telephoneEventPayloadType, long baseTimestamp,
                            Instant start) throws IOException {
        // @start region=dtmf-packets
        var tones = DtmfToneSequence.of("1234#");
        for (var packet : tones.packets(8000, Duration.ofMillis(50), 10)) {
            sleepUntil(start.plus(packet.sendTime()));
            var payload = PacketizedPayload.of(packet.event().toBuffer(), packet.marker());
            sendStream.sendWithPayloadType(telephoneEventPayloadType, List.of(payload),
                    (baseTimestamp + packet.timestampOffset()) & 0xFFFF_FFFFL, OutgoingPacketScheduler.Priority.AUDIO);
        }
        // @end
    }

    static void payloadFormat(EncodedFrame frame, RtpSendStream sendStream) throws IOException {
        // @start region=payload-format
        var format = PayloadFormat.of(Codec.vp8());
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        sendStream.send(packetizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.VIDEO);
        // @end
    }

    static void log(RtcpPacket packet) {
    }

    static void rtpSession(RtpTransport transport, HeaderExtensionMap bundleExtensions, ByteBuffer opusFrame,
                           long timestamp) throws IOException {
        // @start region=rtp-session
        var session = RtpSession.builder(transport)
                .cname("parley")
                .extensions(bundleExtensions)
                .rtcpListener(packet -> log(packet))
                .build();
        var audio = session.createSendStream(SendStreamConfig.builder("0", 0x1234, 111, 48_000)
                .extensions(bundleExtensions)
                .build());
        audio.send(List.of(PacketizedPayload.of(opusFrame, false)), timestamp,
                OutgoingPacketScheduler.Priority.AUDIO);
        // @end
    }

    static void writeRtp(ByteBuffer buffer) {
    }

    static void srtpTransport(DtlsTransport dtls, List<DtlsFingerprint> remoteFingerprints, Queue<ByteBuffer> received,
                              int rtpLength) throws Exception {
        // @start region=srtp-transport
        var srtp = SrtpTransport.dtlsSrtp(dtls);
        // the packet is valid only during the call, so a receiver that keeps it keeps a copy
        srtp.setRtpReceiver((packet, arrival) -> received.add(ByteBuffer.allocate(packet.remaining())
                .put(packet.duplicate()).flip()));
        dtls.handshake(DtlsRole.CLIENT, remoteFingerprints, Duration.ofSeconds(10));
        var buffer = ByteBuffer.allocate(1500);          // leave srtp.protectionOverhead() spare bytes
        writeRtp(buffer.limit(rtpLength));
        srtp.sendRtp(buffer);
        // @end
    }

    static void forwardedTrack(RemoteTrack remote, PeerConnection subscriber, String selectedLayer) {
        // @start region=forwarded-track
        var forwarded = LocalTrack.forwarded("relay-" + remote.id(), remote.kind());
        subscriber.addTrack(forwarded, "stream-1");
        try (var packets = remote.packets()) {
            for (var packet : packets) {
                if (packet.rid().filter(selectedLayer::equals).isPresent()) {
                    forwarded.write(packet);
                }
            }
        }
        // @end
    }

    static void log(TransportAssembly.State state) {
    }

    static void transportAssembly(ParleyRuntime runtime, InetSocketAddress relayAddress, SrtpMasterKey masterKey)
            throws IOException {
        // @start region=transport-assembly
        try (var assembly = TransportAssembly.create(runtime, state -> log(state))) {
            var path = assembly.udp(new InetSocketAddress(0), true);
            path.connect(relayAddress);
            var srtp = assembly.srtpKeyed(path, SrtpKeying.symmetric(masterKey), SrtpOptions.DEFAULT);
            srtp.setAuthenticatedObserver(arrivalNanos -> path.confirmSource());
            var session = assembly.rtpSession(RtpSession.builder(srtp));
            // ... send and receive media; closing the assembly closes the session, SRTP and the socket, in that order
        }
        // @end
    }

    static void sharedScheduler(DtlsCertificate certificate) {
        // @start region=shared-scheduler
        try (var timers = Scheduler.ofThread(Thread.ofPlatform().daemon(true).factory())) {
            var runtime = ParleyRuntime.builder()
                    .scheduler(timers)
                    .build();
            var agent = IceAgent.builder().runtime(runtime).build();
            var dtls = DtlsTransport.over(agent, DtlsConfig.of(certificate).withRuntime(runtime));
            // the agent's checks and the DTLS retransmissions now share the timers' thread
        }
        // @end
    }
}
