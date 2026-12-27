package com.github.auties00.parley.datachannel;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/// The fuzz target of the Data Channel Establishment Protocol (RFC 8832) reader, which reads every message the peer
/// sends with payload protocol identifier 50 (`tools/fuzz/README.md`).
class DcepFuzzTargets {
    /// The message types of RFC 8832 section 8.2.1.
    private static final int OPEN = 0x03;
    private static final int ACK = 0x02;

    /// Parses one message; the reader reports a malformed one as empty and never throws. An accepted message must be
    /// a `DATA_CHANNEL_ACK` or a `DATA_CHANNEL_OPEN` whose label and protocol are the UTF-8 the length fields of
    /// RFC 8832 section 5.1 delimit, and whose channel type and priority are those of its header.
    @FuzzTest
    void message(byte[] data) throws Exception {
        var run = Fuzz.start();
        var parsed = DcepMessage.parse(ByteBuffer.wrap(data));
        if (parsed.isEmpty()) {
            run.reject("parse: empty");
            return;
        }
        run.accept();
        run.require(data.length > 0, () -> "a message of no bytes");
        switch (parsed.get()) {
            case DcepMessage.Ack _ -> {
                run.require(data[0] == ACK, () -> "an ACK of type 0x" + Integer.toHexString(data[0] & 0xFF));
                run.output("Ack");
            }
            case DcepMessage.Open open -> {
                run.require(data[0] == OPEN && data.length >= 12, () -> "an OPEN of type 0x"
                        + Integer.toHexString(data[0] & 0xFF) + " and " + data.length + " bytes");
                var channelType = data[1] & 0xFF;
                var priority = (data[2] & 0xFF) << 8 | data[3] & 0xFF;
                var reliability = (data[4] & 0xFFL) << 24 | (data[5] & 0xFFL) << 16 | (data[6] & 0xFFL) << 8
                        | data[7] & 0xFFL;
                var labelLength = (data[8] & 0xFF) << 8 | data[9] & 0xFF;
                var protocolLength = (data[10] & 0xFF) << 8 | data[11] & 0xFF;
                run.require(12 + labelLength + protocolLength <= data.length, () -> "an OPEN whose label and protocol"
                        + " overrun its " + data.length + " bytes");
                // RFC 8832 section 5.1: the reliability parameter of a reliable channel (types 0x00 and 0x80) is
                // ignored on the receiving side
                var reliable = (channelType & 0x7F) == 0;
                run.require(open.channelType() == channelType && open.priority() == priority
                                && (reliable || open.reliabilityParameter() == reliability),
                        () -> "an OPEN whose fields are not those of its header (RFC 8832 section 5.1): " + open);
                run.require(open.label().equals(utf8(Arrays.copyOfRange(data, 12, 12 + labelLength)))
                                && open.protocol().equals(utf8(Arrays.copyOfRange(data, 12 + labelLength,
                                12 + labelLength + protocolLength))),
                        () -> "an OPEN whose label or protocol is not the UTF-8 its lengths delimit: " + open);
                run.output("Open");
            }
        }
    }

    /// {@return strictly decoded UTF-8, or `null` when the bytes are not UTF-8}
    private static String utf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException exception) {
            return null;
        }
    }


    /// {@return the seeds: the messages of RFC 8832 section 5, an OPEN of a reliable ordered channel labelled `chat`
    /// with protocol `json`, an OPEN of a partially reliable one, and an ACK}
    static FuzzSeeds seeds() {
        return new FuzzSeeds()
                .add("message", "valid-Open.bin", FuzzSeeds.hex("03 00 0100 00000000 0004 0004 63686174 6a736f6e"))
                .add("message", "valid-Open-partial.bin", FuzzSeeds.hex("03 81 0080 00000003 0002 0000 6869"))
                .add("message", "valid-Ack.bin", FuzzSeeds.hex("02"))
                // a reliable channel with a reliability parameter, which the receiver ignores (found by fuzzing)
                .add("message", "valid-Open-reliable-with-parameter.bin",
                        FuzzSeeds.hex("03 00 0100 15000000 0004 0004 63686174 6a736f6e"))
                .add("message", "open-overrun.bin", FuzzSeeds.hex("03 00 0100 00000000 00ff 0000 63"));
    }
}
