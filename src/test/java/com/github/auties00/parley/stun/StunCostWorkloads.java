package com.github.auties00.parley.stun;

import com.github.auties00.parley.harness.cost.CostWorkload;

import java.nio.ByteBuffer;
import java.util.List;

/// The cost workloads of the STUN codec: one message of many attributes, up to the 64 KiB a datagram that reaches the
/// shared port may hold and the 16-bit message length allows (RFC 8489 section 5). Decoding and encoding it cost what
/// its attributes are, each read or written once.
public final class StunCostWorkloads {
    private StunCostWorkloads() {
        throw new AssertionError();
    }

    /// {@return a Binding request of `count` attributes of an unknown comprehension-optional type (RFC 8489 section
    /// 14: `0x8000` to `0xFFFF`, which a reader must ignore), each with four bytes of value}
    static byte[] message(int count) {
        var length = count * 8;
        var buffer = ByteBuffer.allocate(20 + length);
        buffer.putShort((short) 0x0001).putShort((short) length).putInt(0x2112A442);
        buffer.put(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12});
        for (var index = 0; index < count; index++) {
            buffer.putShort((short) 0xC0DE).putShort((short) 4).putInt(index);
        }
        return buffer.array();
    }

    /// A message of `size` attributes: decoded, then encoded again.
    public static final class Attributes implements CostWorkload {
        @Override
        public Run prepare(int size) throws Exception {
            var bytes = message(size);
            var decoded = StunMessage.decode(ByteBuffer.wrap(bytes.clone()));
            return new Run(size, List.of(
                    new Step("decode", () -> StunMessage.decode(ByteBuffer.wrap(bytes))),
                    new Step("encode", () -> decoded.encode(false))));
        }
    }
}
