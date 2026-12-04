package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.transport.SrtpTransport;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The receive path of a session while another thread sends large frames on it: `receive` sends one Opus packet
/// from a peer session, which the session under test decrypts, routes and delivers on the same thread, while `send`
/// sends 200,000-byte VP8 key frames (about 170 packets) with ULPFEC at 50% from the session under test into a
/// transport that drops them. The time of `receive` is the latency the sender adds to every received packet by
/// holding the session lock; it must stay near the uncontended figure rather than grow with the frame.
@State(Scope.Group)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ContendedReceiveBenchmark {
    private static final long VIDEO_SSRC = 0x11223344L;
    private static final long AUDIO_SSRC = 0x55667788L;

    private volatile long now = 1_000_000_000L;
    private RtpSession session;
    private RtpSession peer;
    private RtpSendStream video;
    private RtpSendStream audio;
    private Packetizer videoPacketizer;
    private Packetizer audioPacketizer;
    private byte[] videoData;
    private byte[] audioData;
    private long videoTimestamp;
    private long audioTimestamp;
    private int pictureId;
    private long received;

    @Setup
    public void setup() {
        var local = new MediaPipelineBenchmark.End();
        var remote = new MediaPipelineBenchmark.End();
        local.peer = remote;
        remote.peer = local;
        // Every datagram the session under test sends is dropped, so only the peer's audio reaches a receiver
        local.dropEvery = 1;
        var a = MediaPipelineBenchmark.crypto(1);
        var b = MediaPipelineBenchmark.crypto(2);
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 3,
                HeaderExtensionUris.TRANSPORT_WIDE_CC));
        session = RtpSession.builder(SrtpTransport.sdes(local, a, b)).clock(() -> now).manualTimers()
                .random(new SplittableRandom(1)).localSsrc(0x1000).cname("local").extensions(extensions).build();
        peer = RtpSession.builder(SrtpTransport.sdes(remote, b, a)).clock(() -> now).manualTimers()
                .random(new SplittableRandom(2)).localSsrc(0x2000).cname("peer").extensions(extensions).build();
        var fec = new FecConfig.Ulpfec(100, 101, 50);
        video = session.createSendStream(SendStreamConfig.builder("0", VIDEO_SSRC, 96, 90_000)
                .extensions(extensions).feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).fec(fec)
                .build());
        audio = peer.createSendStream(SendStreamConfig.builder("1", AUDIO_SSRC, 111, 48_000)
                .extensions(extensions).feedback(Set.of(FeedbackMechanism.TRANSPORT_CC)).build());
        session.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).mid("1").ssrc(AUDIO_SSRC)
                .extensions(extensions).feedback(Set.of(FeedbackMechanism.TRANSPORT_CC)).build())
                .setPacketReceiver(_ -> received++);
        videoPacketizer = PayloadFormat.of(Codec.vp8()).packetizer();
        audioPacketizer = PayloadFormat.of(Codec.opus()).packetizer();
        videoData = new byte[200_000];
        new Random(3).nextBytes(videoData);
        videoData[0] = 0x10;
        audioData = new byte[160];
        new Random(4).nextBytes(audioData);
        audioData[0] = 0x78;
    }

    @TearDown
    public void tearDown() {
        session.close();
        peer.close();
    }

    /// Sends one 200,000-byte key frame from the session under test.
    @Benchmark
    @Group("contended")
    @GroupThreads(1)
    public void send() throws IOException {
        videoTimestamp += 3000;
        var id = pictureId++ & 0x7FFF;
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(videoData), videoTimestamp & 0xFFFFFFFFL, true)
                .withMetadata(Vp8FrameMetadata.none().withPictureId(id));
        video.send(videoPacketizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.VIDEO);
    }

    /// Receives one Opus packet on the session under test.
    @Benchmark
    @Group("contended")
    @GroupThreads(1)
    public long receive() throws IOException {
        audioTimestamp += 960;
        var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(audioData), audioTimestamp & 0xFFFFFFFFL, true);
        audio.send(audioPacketizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.AUDIO);
        return received;
    }
}
