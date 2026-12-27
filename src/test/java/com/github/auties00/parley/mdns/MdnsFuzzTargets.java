package com.github.auties00.parley.mdns;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;

/// The fuzz target of the multicast DNS message reader, which reads every datagram on the mDNS group that hides
/// host candidates behind `.local` names (`tools/fuzz/README.md`).
class MdnsFuzzTargets {
    /// Decodes one datagram. A decoded message must have the header of RFC 1035 section 4.1.1 with an `OPCODE` and
    /// an `RCODE` of zero, the only ones RFC 6762 sections 18.3 and 18.11 let a receiver act on, and no more
    /// questions or answers than its header counts.
    @FuzzTest
    void message(byte[] data) throws Exception {
        var run = Fuzz.start();
        var decoded = run.value("decode", MdnsFormatException.class, () -> MdnsMessage.decode(ByteBuffer.wrap(data)));
        if (decoded.isEmpty()) {
            return;
        }
        var message = decoded.get();
        run.require(data.length >= 12, () -> "decoded " + data.length + " bytes, shorter than the 12-byte header");
        var flags = (data[2] & 0xFF) << 8 | data[3] & 0xFF;
        run.require((flags >>> 11 & 0xF) == 0 && (flags & 0xF) == 0, () -> "decoded OPCODE " + (flags >>> 11 & 0xF)
                + " and RCODE " + (flags & 0xF) + " (RFC 6762 sections 18.3 and 18.11)");
        run.require(message.id() == ((data[0] & 0xFF) << 8 | data[1] & 0xFF), () -> "id " + message.id());
        run.require(message.response() == ((flags & 0x8000) != 0), () -> "QR " + message.response());
        var questions = (data[4] & 0xFF) << 8 | data[5] & 0xFF;
        var answers = (data[6] & 0xFF) << 8 | data[7] & 0xFF;
        run.require(message.questions().size() <= questions && message.answers().size() <= answers,
                () -> message.questions().size() + " questions and " + message.answers().size() + " answers for"
                        + " header counts " + questions + " and " + answers);
        message.toString();
        run.output("MdnsMessage");
        if (!message.questions().isEmpty()) {
            run.output("Question");
        }
        if (!message.answers().isEmpty()) {
            run.output("Answer");
        }
    }


    /// {@return the seeds: laid out by RFC 1035 section 4.1, a query for the A record of a `.local` name with the
    /// unicast-response bit of RFC 6762 section 5.4, and the response that answers it with the cache-flush bit of
    /// section 10.2 and a compressed name}
    static FuzzSeeds seeds() {
        var name = "0f 3666646234616530643438652d3031 05 6c6f63616c 00";
        return new FuzzSeeds()
                .add("message", "valid-Question.bin", FuzzSeeds.hex("0000 0000 0001 0000 0000 0000 " + name + " 0001 8001"))
                .add("message", "valid-Answer.bin", FuzzSeeds.hex("0000 8400 0000 0001 0000 0000 " + name
                        + " 0001 8001 00000078 0004 c0000201"))
                .add("message", "valid-MdnsMessage-compressed.bin", FuzzSeeds.hex("0000 8400 0001 0001 0000 0000 " + name
                        + " 0001 0001 c00c 0001 8001 00000078 0004 c0000201"))
                .add("message", "pointer-loop.bin", FuzzSeeds.hex("0000 0000 0001 0000 0000 0000 c00c 0001 0001"));
    }
}
