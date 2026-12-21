package com.github.auties00.parley.stun;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// A control message of a tunnelled protocol read and written in a [StunDialect] with a custom codec and a cookie of
/// its own: a request of method `0x1C5` with an 8-byte attribute the dialect's codec decodes, a 16-byte token the
/// dialect declares known, and `FINGERPRINT`.
///
/// `decode` measures the dialect's lookups (the method of a number no RFC defines, an attribute with a codec, one
/// declared known) beside the standard decode of [StunBenchmark]: the lookups allocate nothing, so the message costs
/// what the standard one does plus what the codec allocates, its attribute. `decodeUnnamedMethod` decodes the same
/// message under a method the dialect does not name, which [StunMethod#of(int)] resolves from its cache without
/// allocating, so it costs what `decode` does. `encode` writes the message into a reused buffer through the codec.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class StunDialectBenchmark {
    /// The attribute the dialect's codec decodes.
    private static final int TAG = 0x7F21;

    /// The attribute the dialect declares known.
    private static final int TOKEN = 0x7F10;

    private StunDialect dialect;
    private StunMessage message;
    private ByteBuffer encoded;
    private ByteBuffer unnamed;
    private ByteBuffer destination;

    @Setup
    public void setup() {
        dialect = StunDialect.builder(StunDialect.RFC8489)
                .method(0x1C5, "PING")
                .knownAttribute(TOKEN)
                .codec(TAG, new TagCodec())
                .cookie(0x0BADC0DE, true)
                .build();
        var attributes = List.<StunAttribute>of(
                new Tag(0x0123456789ABCDEFL),
                new StunAttribute.Unknown(TOKEN, ByteBuffer.wrap(new byte[16])));
        message = StunMessage.request(StunMethod.of(0x1C5), attributes).withDialect(dialect);
        encoded = message.encode(true);
        unnamed = StunMessage.request(StunMethod.of(0x2A5), attributes).withDialect(dialect).encode(true);
        destination = ByteBuffer.allocate(256);
    }

    /// Decodes the message in the dialect, verifying its fingerprint.
    @Benchmark
    public StunMessage decode() throws StunFormatException {
        return StunMessage.decode(encoded, dialect);
    }

    /// Decodes the message under a method the dialect does not name, verifying its fingerprint.
    @Benchmark
    public StunMessage decodeUnnamedMethod() throws StunFormatException {
        return StunMessage.decode(unnamed, dialect);
    }

    /// Encodes the message with its fingerprint into a reused buffer.
    @Benchmark
    public int encode() {
        destination.clear();
        return message.encodeTo(destination, true);
    }

    /// A 64-bit tag.
    record Tag(long value) implements StunAttribute.Custom {
        @Override
        public int type() {
            return TAG;
        }
    }

    /// Reads and writes [Tag] in eight bytes.
    static final class TagCodec implements StunAttributeCodec<Tag> {
        @Override
        public Tag decode(int type, ByteBuffer value, StunTransactionId transactionId) throws StunFormatException {
            if (value.remaining() != 8) {
                throw new StunFormatException("tag of " + value.remaining() + " bytes");
            }
            return new Tag(value.getLong(value.position()));
        }

        @Override
        public int encodedLength(Tag attribute) {
            return 8;
        }

        @Override
        public void encode(Tag attribute, ByteBuffer destination, StunTransactionId transactionId) {
            destination.putLong(attribute.value());
        }
    }
}
