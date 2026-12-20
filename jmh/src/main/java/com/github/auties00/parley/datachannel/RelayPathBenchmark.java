package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.DatagramDemux;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.ReceiveStreamConfig;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// The media path of a relay leg that carries SRTP inside one data channel, both ways, over real DTLS 1.2
/// associations on an in-memory datagram path that delivers on the sending thread.
///
/// The local end runs the data channel's datagram view, a [DatagramDemux] that sends RTP and RTCP to
/// [SrtpTransport#keyed] and a control class of its own to another route, and an [RtpSession] that sends through a
/// running [CongestionController]'s pacer. The relay end keeps a keyed SRTP transport on its own view.
///
/// - `receive`: the relay protects an audio packet and sends it; the local end takes it from its view through the
///   demultiplexer, unprotects it and delivers it to the session's receive stream.
/// - `send`: the local session sends an audio frame, which the pacer sends inline, SRTP protects and the data
///   channel carries through SCTP and DTLS to the relay, which unprotects it.
///
/// Every step runs on the thread that sent the packet, so the operation waits for the delivery by spinning, which
/// parks nothing. Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler`: what parks remain come from the
/// threads that run on their own beside the path (the SCTP association's timer and writer, the session's RTCP timer,
/// the pacer), not from a hand-off of each packet. Parley's layers take no lock per packet that another thread holds
/// for long (the view finds its channel, and the channel its room to send, without the transport's lock or the
/// association's), so nearly all of them are the SCTP association's own: its writer thread takes over the input and
/// the writes of a thread that finds the association's lock held, which wakes it and now and then parks the sending
/// thread on that lock. They stay below one park per operation, and removing them takes a change in the association,
/// not in Parley; the park check gates the figure with a fixed margin and a ceiling below one park per operation, so
/// a hand-off of every packet in Parley's layers fails it.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RelayPathBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The payload protocol identifier the relay leg's channel carries.
    private static final int PPID = 53;

    /// The stream id both ends negotiate for the relay leg's channel.
    private static final int CHANNEL_ID = 4;

    /// The class of the control protocol that shares the channel, starting with `0x09`.
    private static final int CONTROL = PacketClassifier.CUSTOM_BASE;

    /// The SSRC the relay sends from.
    private static final long RELAY_SSRC = 0x2000_0001L;

    /// The SSRC the local session sends from.
    private static final long LOCAL_SSRC = 0x1000_0001L;

    /// The Opus payload type.
    private static final int OPUS = 111;

    /// The size of one audio frame's payload, in bytes.
    @Param({"160"})
    public int payloadSize;

    private DtlsDataChannels channels;
    private DataChannelDatagramTransport localView;
    private DataChannelDatagramTransport relayView;
    private DatagramDemux demux;
    private SrtpTransport localSrtp;
    private SrtpTransport relaySrtp;
    private CongestionController controller;
    private RtpSession session;
    private RtpSendStream stream;
    private Packetizer packetizer;
    private ByteBuffer relayPacket;
    private byte[] payload;
    private int relaySequence;
    private long relayTimestamp;
    private long localTimestamp;

    /// The packets the local session's receive stream delivered, written on the delivering thread.
    private volatile long receivedLocally;

    /// The RTP and RTCP packets the relay unprotected, written on the delivering thread.
    private volatile long receivedByRelay;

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
    public void setup() throws Exception {
        channels = DtlsDataChannels.connect(DtlsVersion.DTLS_1_2);
        var init = DataChannelInit.reliable().withNegotiatedId(CHANNEL_ID).withOrdered(false).withMaxRetransmits(0);
        var local = channels.client().createDataChannel("relay", init);
        var remote = channels.server().createDataChannel("relay", init);
        local.awaitOpen(TIMEOUT);
        remote.awaitOpen(TIMEOUT);

        var classifier = PacketClassifier.builder(PacketClassifier.RFC7983).route(0x09, 0x09, CONTROL).build();
        localView = local.asDatagramTransport(PPID);
        relayView = remote.asDatagramTransport(PPID);
        demux = DatagramDemux.over(localView, classifier);
        demux.route(CONTROL).setReceiver((_, _) -> {
        });
        var a = key(1);
        var b = key(2);
        localSrtp = SrtpTransport.keyed(demux.route(PacketClassifier.RTP_RTCP), SrtpKeying.directional(a, b),
                SrtpOptions.DEFAULT);
        relaySrtp = SrtpTransport.keyed(relayView, SrtpKeying.directional(b, a), SrtpOptions.DEFAULT);
        relaySrtp.setRtpReceiver((_, _) -> receivedByRelay++);
        relaySrtp.setRtcpReceiver((_, _) -> receivedByRelay++);

        controller = CongestionController.gcc(CongestionConfig.defaults());
        session = RtpSession.builder(localSrtp)
                .scheduler(controller.pacer())
                .localSsrc(LOCAL_SSRC)
                .cname("local")
                .build();
        stream = session.createSendStream(SendStreamConfig.builder("0", LOCAL_SSRC, OPUS, 48_000).build());
        session.createReceiveStream(ReceiveStreamConfig.builder(OPUS, 48_000).ssrc(RELAY_SSRC).build())
                .setPacketReceiver(_ -> receivedLocally++);
        packetizer = PayloadFormat.of(Codec.opus()).packetizer();
        payload = new byte[payloadSize];
        new Random(3).nextBytes(payload);
        relayPacket = ByteBuffer.allocate(12 + payloadSize + 64);
    }

    @TearDown
    public void tearDown() throws Exception {
        session.close();
        controller.close();
        localSrtp.close();
        relaySrtp.close();
        demux.close();
        channels.close();
    }

    /// The relay sends one protected audio packet, and the operation waits until the local session delivered it.
    @Benchmark
    public long receive() throws IOException {
        relayTimestamp += 960;
        relayPacket.clear();
        relayPacket.put((byte) 0x80).put((byte) OPUS).putShort((short) relaySequence++).putInt((int) relayTimestamp)
                .putInt((int) RELAY_SSRC).put(payload);
        relaySrtp.sendRtp(relayPacket.flip());
        // A datagram the view dropped is never delivered, so the wait counts only those it sent
        var target = relayView.datagramsSent();
        while (receivedLocally < target) {
            Thread.onSpinWait();
        }
        return target;
    }

    /// The local session sends one audio frame, and the operation waits until the relay unprotected it, and the RTCP
    /// the session's timer sent meanwhile.
    @Benchmark
    public long send() throws IOException {
        localTimestamp += 960;
        payload[0] = 0x78;
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), localTimestamp & 0xFFFFFFFFL, true);
        stream.send(packetizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.AUDIO);
        var target = localView.datagramsSent();
        while (receivedByRelay < target) {
            Thread.onSpinWait();
        }
        return target;
    }
}
