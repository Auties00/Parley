package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// What a receiver records of every RTP packet for `getSynchronizationSources` and `getContributingSources`: an
/// audio packet with an `ssrc-audio-level` value, and one a mixer sent with two contributing sources and their
/// `csrc-audio-level` values. The receive path runs it per packet, so it must not allocate. The `staged` cases are
/// a jitter-buffered track's path: the packet's sources kept on arrival and recorded when its frame is delivered.
/// `rotatingContributingSources` is a peer that lists fifteen new identifiers on every packet, which the bounded
/// table answers by evicting the least recently heard.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RecordSourcesBenchmark {
    private PeerConnection connection;
    private RtpReceiver receiver;
    private RtpPacket audio;
    private RtpPacket mixed;
    private RtpPacket[] rotating;
    private int next;

    @Setup
    public void setup() throws RtpFormatException {
        connection = PeerConnection.create();
        receiver = connection.addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY))
                .receiver();
        var packet = ByteBuffer.allocate(160);
        packet.put((byte) 0x90).put((byte) 111).putShort((short) 1).putInt(960).putInt(0x55667788);
        // one-byte header extension: ssrc-audio-level (id 1, length 1), padded to 4 bytes
        packet.putShort((short) 0xBEDE).putShort((short) 1).put((byte) 0x10).put((byte) 0x9E).putShort((short) 0);
        audio = RtpPacket.parse(packet.position(160).flip());
        var mixer = ByteBuffer.allocate(160);
        mixer.put((byte) 0x92).put((byte) 111).putShort((short) 1).putInt(960).putInt(0x55667788);
        mixer.putInt(0x01010101).putInt(0x02020202);
        // ssrc-audio-level (id 1) and csrc-audio-level (id 2, two levels), padded to 8 bytes
        mixer.putShort((short) 0xBEDE).putShort((short) 2).put((byte) 0x10).put((byte) 0x9E)
                .put((byte) 0x21).put((byte) 0x10).put((byte) 0x20).put((byte) 0).putShort((short) 0);
        mixed = RtpPacket.parse(mixer.position(160).flip());
        var random = new java.util.Random(3550);
        rotating = new RtpPacket[4096];
        for (var index = 0; index < rotating.length; index++) {
            var many = ByteBuffer.allocate(160);
            many.put((byte) 0x8F).put((byte) 111).putShort((short) index).putInt(960 * index).putInt(0x55667788);
            for (var csrc = 0; csrc < 15; csrc++) {
                many.putInt(random.nextInt());
            }
            rotating[index] = RtpPacket.parse(many.position(160).flip());
        }
    }

    @TearDown
    public void tearDown() {
        connection.close();
    }

    @Benchmark
    public void audioLevel() {
        receiver.recordPacket(audio, 1, -1);
    }

    @Benchmark
    public void contributingSources() {
        receiver.recordPacket(mixed, 1, 2);
    }

    @Benchmark
    public void stagedAudioLevel() {
        receiver.stagePacket(audio, 1, -1);
        receiver.recordDelivered(960);
    }

    @Benchmark
    public void stagedContributingSources() {
        receiver.stagePacket(mixed, 1, 2);
        receiver.recordDelivered(960);
    }

    @Benchmark
    public void rotatingContributingSources() {
        receiver.recordPacket(rotating[next++ & (rotating.length - 1)], -1, -1);
    }
}
