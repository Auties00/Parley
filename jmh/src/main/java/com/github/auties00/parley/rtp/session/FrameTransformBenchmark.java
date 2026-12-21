package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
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
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The media path of [MediaPipelineBenchmark] with a custom [FrameTransform] on it: `packet` sends one 160-byte Opus
/// frame per operation through a send stream whose packet transform masks the payload in place and appends a 4-byte
/// tag in its tailroom, and a receive stream whose packet transform checks and strips the tag before its receiver
/// sees the packet; `none` sends the same frames through the same streams without a transform, the control `packet`
/// is compared with; `frame` sends one 5,000-byte frame of the opaque passthrough format through a send stream whose
/// frame transform does the same to the whole frame before packetization. Run with `-prof gc`: the packet transform
/// adds no allocation to the send path and, on the receive path, only the view of the packet it delivers (the
/// difference between `packet` and `none`), and the frame transform one array per frame.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class FrameTransformBenchmark {
    @Param({"none", "packet", "frame"})
    public String transform;

    /// Masks the bytes and appends a 4-byte tag.
    static final class Seal implements FrameTransform {
        @Override
        public int tailroom() {
            return 4;
        }

        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            for (var index = offset; index < offset + length; index++) {
                buffer.put(index, (byte) (buffer.get(index) ^ 0x3C));
            }
            buffer.putInt(offset + length, (int) rtpTimestamp);
            return FrameTransform.range(offset, length + 4);
        }
    }

    /// Checks the tag, strips it and unmasks the bytes.
    static final class Open implements FrameTransform {
        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            if (length < 4 || buffer.getInt(offset + length - 4) != (int) rtpTimestamp) {
                return DROP;
            }
            for (var index = offset; index < offset + length - 4; index++) {
                buffer.put(index, (byte) (buffer.get(index) ^ 0x3C));
            }
            return FrameTransform.range(offset, length - 4);
        }
    }

    private RtpSession sender;
    private RtpSession receiver;
    private RtpSendStream stream;
    private Packetizer packetizer;
    private byte[] data;
    private long timestamp;
    private long received;
    private long now = 1_000_000_000L;

    @Setup
    public void setup() {
        var left = new MediaPipelineBenchmark.End();
        var right = new MediaPipelineBenchmark.End();
        left.peer = right;
        right.peer = left;
        var a = MediaPipelineBenchmark.crypto(1);
        var b = MediaPipelineBenchmark.crypto(2);
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        sender = RtpSession.builder(SrtpTransport.sdes(left, a, b)).clock(() -> now).manualTimers()
                .random(new SplittableRandom(1)).localSsrc(0x1000).cname("sender").extensions(extensions).build();
        receiver = RtpSession.builder(SrtpTransport.sdes(right, b, a)).clock(() -> now).manualTimers()
                .random(new SplittableRandom(2)).localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        var audio = !transform.equals("frame");
        var payloadType = audio ? 111 : 96;
        var clockRate = audio ? 48_000 : 90_000;
        stream = sender.createSendStream(SendStreamConfig.builder("0", 0x11223344L, payloadType, clockRate)
                .extensions(extensions).build());
        var receiveStream = receiver.createReceiveStream(ReceiveStreamConfig.builder(payloadType, clockRate)
                .mid("0").ssrc(0x11223344L).extensions(extensions).build());
        receiveStream.setPacketReceiver(packet -> received += packet.payloadLength());
        if (audio) {
            if (transform.equals("packet")) {
                stream.setPacketTransform(new Seal());
                receiveStream.setPacketTransform(new Open());
            }
            packetizer = PayloadFormat.of(Codec.opus()).packetizer();
            data = new byte[160];
        } else {
            stream.setFrameTransform(new Seal());
            packetizer = PayloadFormat.of(Codec.of("video/x-opaque", 90_000)).packetizer();
            data = new byte[5000];
        }
        new Random(3).nextBytes(data);
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
    }

    /// Sends one frame through both sessions.
    @Benchmark
    public long sendReceive() throws IOException {
        now += 1_000_000L;
        EncodedFrame frame;
        if (!transform.equals("frame")) {
            timestamp += 960;
            data[0] = 0x78;
            frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(data), timestamp & 0xFFFFFFFFL, true);
            stream.send(packetizer.packetize(frame), frame.rtpTimestamp(), OutgoingPacketScheduler.Priority.AUDIO);
        } else {
            timestamp += 3000;
            frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), timestamp & 0xFFFFFFFFL, false);
            stream.send(frame, packetizer, OutgoingPacketScheduler.Priority.VIDEO);
        }
        return received;
    }
}
