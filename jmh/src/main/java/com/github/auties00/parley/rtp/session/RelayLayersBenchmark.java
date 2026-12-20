package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.PacerAccess;
import com.github.auties00.parley.datachannel.DataChannelDatagramTransport;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DatagramViewAccess;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramDemux;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The layers a relay leg adds above the data channel's association, each direction on one thread with nothing
/// timed beside it, so what they allocate per packet is gated without the noise of SCTP and DTLS.
///
/// - `receiveWithoutEscapeAnalysis`: an SRTP audio packet, protected by the relay's keys, is handed to the data channel's datagram view
///   as the association's delivery hands it a message; the view copies it into its reused buffer, a
///   [DatagramDemux] routes it to a keyed [SrtpTransport], which unprotects it in place, and the [RtpSession]
///   delivers it to its receive stream.
/// - `sendWithoutEscapeAnalysis`: the session sends one audio frame, which a pacer driven by hand sends inline, the keyed SRTP transport
///   protects and the demultiplexer's route writes to a transport that counts it.
///
/// Both sessions run on a manual clock without timers, and the fork runs with escape analysis off, so the allocation
/// per operation counts every object the path creates whatever the runner's JIT makes of it, and the allocation
/// check gates it strictly: one more object per packet fails it. With `-prof gc` it is, on receive, the relay's
/// protection of the packet and the packet view the session parses, and, on send, the frame and its packetization,
/// the packet the stream writes and its protection; the view, the demultiplexer, the inline pacer and the routing
/// allocate nothing.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
public class RelayLayersBenchmark {
    /// The payload protocol identifier of the relay leg's channel.
    private static final int PPID = 53;

    /// The SSRC the relay sends from.
    private static final long RELAY_SSRC = 0x2000_0001L;

    /// The SSRC the local session sends from.
    private static final long LOCAL_SSRC = 0x1000_0001L;

    /// The Opus payload type.
    private static final int OPUS = 111;

    /// The size of one audio frame's payload, in bytes.
    @Param({"160"})
    public int payloadSize;

    private long now = 1_000_000_000L;
    private SctpTransport sctp;
    private DataChannelDatagramTransport view;
    private DatagramDemux receiveDemux;
    private SrtpTransport receiveSrtp;
    private RtpSession receiveSession;
    private SrtpTransport relaySrtp;
    private Capture relayWire;
    private ByteBuffer relayPacket;
    private int relaySequence;
    private long relayTimestamp;
    private Counting sendLower;
    private DatagramDemux sendDemux;
    private SrtpTransport sendSrtp;
    private RtpSession sendSession;
    private RtpSendStream stream;
    private Packetizer packetizer;
    private byte[] payload;
    private long localTimestamp;

    /// The packets the receive stream delivered.
    private long received;

    /// A transport below the relay's SRTP that keeps the last protected packet in a buffer reused for every one.
    private static final class Capture implements DatagramTransport {
        private final ByteBuffer wire = ByteBuffer.allocate(2048);

        @Override
        public void send(ByteBuffer datagram) {
            var length = datagram.remaining();
            wire.limit(wire.capacity()).put(0, datagram, datagram.position(), length).position(0).limit(length);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    /// A transport at the bottom of the send path that counts what it is given.
    private static final class Counting implements DatagramTransport {
        private long sent;

        @Override
        public void send(ByteBuffer datagram) {
            sent++;
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    static SrtpMasterKey key(long seed) {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var random = new Random(seed);
        var key = new byte[suite.masterKeyLength()];
        var salt = new byte[suite.masterSaltLength()];
        random.nextBytes(key);
        random.nextBytes(salt);
        return SrtpMasterKey.of(suite, key, salt);
    }

    @Setup
    public void setup() throws IOException {
        var a = key(1);
        var b = key(2);
        var classifier = PacketClassifier.RFC7983;

        // the association is never connected: its channel only gives the view the layers above receive from
        sctp = SctpTransport.overDatagrams(new Counting(), SctpConfig.defaults());
        var channel = sctp.createDataChannel("relay", DataChannelInit.reliable().withNegotiatedId(4)
                .withOrdered(false).withMaxRetransmits(0));
        view = channel.asDatagramTransport(PPID);
        receiveDemux = DatagramDemux.over(view, classifier);
        receiveSrtp = SrtpTransport.keyed(receiveDemux.route(PacketClassifier.RTP_RTCP), SrtpKeying.directional(a, b),
                SrtpOptions.DEFAULT);
        receiveSession = RtpSession.builder(receiveSrtp).clock(() -> now).manualTimers()
                .random(new SplittableRandom(1)).localSsrc(LOCAL_SSRC).cname("local").build();
        receiveSession.createReceiveStream(ReceiveStreamConfig.builder(OPUS, 48_000).ssrc(RELAY_SSRC).build())
                .setPacketReceiver(_ -> received++);
        relayWire = new Capture();
        relaySrtp = SrtpTransport.keyed(relayWire, SrtpKeying.directional(b, a), SrtpOptions.DEFAULT);
        relayPacket = ByteBuffer.allocate(12 + payloadSize + 64);

        sendLower = new Counting();
        sendDemux = DatagramDemux.over(sendLower, classifier);
        sendSrtp = SrtpTransport.keyed(sendDemux.route(PacketClassifier.RTP_RTCP), SrtpKeying.directional(a, b),
                SrtpOptions.DEFAULT);
        sendSession = RtpSession.builder(sendSrtp).clock(() -> now).manualTimers().random(new SplittableRandom(2))
                .scheduler(PacerAccess.manualPacer(() -> now, 2_000_000)).localSsrc(LOCAL_SSRC).cname("local")
                .build();
        stream = sendSession.createSendStream(SendStreamConfig.builder("0", LOCAL_SSRC, OPUS, 48_000).build());
        packetizer = PayloadFormat.of(Codec.opus()).packetizer();
        payload = new byte[payloadSize];
        new Random(3).nextBytes(payload);
    }

    @TearDown
    public void tearDown() {
        receiveSession.close();
        sendSession.close();
        receiveSrtp.close();
        sendSrtp.close();
        relaySrtp.close();
        receiveDemux.close();
        sendDemux.close();
        sctp.close();
    }

    /// The relay's protected audio packet goes up from the view to the session's receive stream.
    @Benchmark
    public long receiveWithoutEscapeAnalysis() throws IOException {
        now += 20_000_000;
        relayTimestamp += 960;
        relayPacket.clear();
        relayPacket.put((byte) 0x80).put((byte) OPUS).putShort((short) relaySequence++).putInt((int) relayTimestamp)
                .putInt((int) RELAY_SSRC).put(payload);
        relaySrtp.sendRtp(relayPacket.flip());
        DatagramViewAccess.deliver(view, PPID, relayWire.wire, now);
        return received;
    }

    /// The session's audio frame goes down through the inline pacer and SRTP to the demultiplexer's route.
    @Benchmark
    public long sendWithoutEscapeAnalysis() throws IOException {
        now += 20_000_000;
        localTimestamp += 960;
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), localTimestamp & 0xFFFFFFFFL, true);
        stream.send(packetizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.AUDIO);
        return sendLower.sent;
    }
}
