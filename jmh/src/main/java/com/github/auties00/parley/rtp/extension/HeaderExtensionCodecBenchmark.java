package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.openjdk.jmh.annotations.*;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// Decoding a [CustomHeaderExtension] on access through the codec a [HeaderExtensionRegistry] holds for it, which a
/// [HeaderExtensionMap] resolved by element id when it was built: an array index, the codec's in-place read and the
/// value, with no lookup by URI and no view of the element.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class HeaderExtensionCodecBenchmark {
    /// The URI of the benchmark's extension.
    private static final URI COUNTER = URI.create("urn:example:params:rtp-hdrext:frame-counter");

    /// A 16-bit frame counter.
    ///
    /// @param value the counter
    record FrameCounter(int value) implements CustomHeaderExtension {
        @Override
        public URI uri() {
            return COUNTER;
        }

        @Override
        public int encodedLength() {
            return 2;
        }

        @Override
        public void writeTo(ByteBuffer destination) {
            destination.put((byte) (value >>> 8)).put((byte) value);
        }
    }

    /// The codec of [FrameCounter], reading the value in place.
    static final class Codec implements HeaderExtensionCodec<FrameCounter> {
        @Override
        public URI uri() {
            return COUNTER;
        }

        @Override
        public FrameCounter parse(ByteBuffer buffer, int offset, int length) {
            return new FrameCounter((buffer.get(offset) & 0xFF) << 8 | buffer.get(offset + 1) & 0xFF);
        }
    }

    private HeaderExtensionMap map;
    private RtpPacket packet;

    @Setup
    public void setup() throws RtpFormatException {
        map = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID, 7, COUNTER))
                .withRegistry(HeaderExtensionRegistry.of(new Codec()));
        packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(256)).ssrc(1)
                .extension(1, new Mid("0").encode()).extension(7, new FrameCounter(0x1234).encode())
                .payload(ByteBuffer.allocate(100)).finish());
    }

    /// Decodes the custom element of a packet by id.
    @Benchmark
    public Optional<HeaderExtension> decodeById() throws RtpFormatException {
        return map.decode(packet, 7);
    }

    /// Decodes the custom element of a packet by URI.
    @Benchmark
    public Optional<HeaderExtension> decodeByUri() throws RtpFormatException {
        return map.decode(packet, COUNTER);
    }
}
