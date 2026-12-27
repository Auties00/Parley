package com.github.auties00.parley.turn;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.stun.StunMessage;

import java.nio.ByteBuffer;

/// The fuzz targets of the TURN framing a client reads from its server: ChannelData messages over UDP, and the
/// framing of STUN and ChannelData messages on a TCP or TLS stream (`tools/fuzz/README.md`).
class TurnFuzzTargets {
    /// The channel numbers of RFC 8656 section 12: `0x4000` through `0x4FFF`.
    private static final int FIRST_CHANNEL = 0x4000;
    private static final int LAST_CHANNEL = 0x4FFF;

    /// The first byte chooses the transport: even, one datagram read as a ChannelData message; odd, a stream cut into
    /// frames as the TURN client cuts it. A ChannelData message must name a channel of RFC 8656 section 12 and carry
    /// the number of bytes its header declares (section 12.4); on a stream it takes the bytes of section 12.5, padded
    /// to a multiple of four, and a STUN message its 20-byte header and its declared length (RFC 8489 section 5).
    @FuzzTest
    void channelData(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var stream = input.u8() % 2 == 1;
        var bytes = input.rest();
        if (!stream) {
            datagram(run, ByteBuffer.wrap(bytes));
            return;
        }
        var buffer = ByteBuffer.wrap(bytes);
        while (buffer.remaining() >= 4) {
            var first = buffer.get(buffer.position()) & 0xFF;
            var declared = (buffer.get(buffer.position() + 2) & 0xFF) << 8 | buffer.get(buffer.position() + 3) & 0xFF;
            int frame;
            if (first < 0x40) {
                frame = StunMessage.frameLength(buffer);
                run.require(frame == 20 + declared, () -> "a STUN frame of " + frame + " bytes for a declared length of "
                        + declared + " (RFC 8489 section 5: 20 + length)");
            } else if (first < 0x80) {
                frame = ChannelData.streamFrameLength(buffer);
                run.require(frame == 4 + (declared + 3) / 4 * 4, () -> "a ChannelData frame of " + frame
                        + " bytes for a declared length of " + declared + " (RFC 8656 section 12.5: padded to 4)");
            } else {
                run.reject("stream: an unframed byte 0x" + Integer.toHexString(first));
                return;
            }
            if (buffer.remaining() < frame) {
                run.accept();
                return;
            }
            if (first >= 0x40) {
                datagram(run, buffer.slice(buffer.position(), 4 + declared));
            }
            run.output("StreamFrame");
            buffer.position(buffer.position() + frame);
        }
        run.accept();
    }

    /// Reads one ChannelData message the way the client does, checking it against RFC 8656 section 12.4.
    private static void datagram(com.github.auties00.parley.fuzz.FuzzRun run, ByteBuffer packet) {
        var bytes = new byte[packet.remaining()];
        packet.duplicate().get(bytes);
        if (!ChannelData.isChannelData(packet)) {
            run.reject("not a ChannelData message");
            return;
        }
        run.accept();
        run.require(bytes.length >= 4, () -> "a ChannelData message of " + bytes.length + " bytes");
        var channel = ChannelData.channel(packet);
        var expectedChannel = (bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF;
        var declared = (bytes[2] & 0xFF) << 8 | bytes[3] & 0xFF;
        run.require(channel == expectedChannel && channel >= FIRST_CHANNEL && channel <= LAST_CHANNEL,
                () -> "accepted channel " + channel + " (RFC 8656 section 12: 0x4000 to 0x4FFF)");
        var payload = ChannelData.payload(packet);
        run.require(payload.remaining() == declared && 4 + declared <= bytes.length, () -> "a payload of "
                + payload.remaining() + " bytes for a declared length of " + declared + " in " + bytes.length);
        for (var i = 0; i < declared; i++) {
            var index = i;
            run.require(payload.get(payload.position() + i) == bytes[4 + i], () -> "payload byte " + index
                    + " is not the byte received");
        }
        run.output("ChannelData");
    }


    /// {@return the seeds: a ChannelData message of RFC 8656 section 12.4, and a stream of a STUN binding request
    /// (RFC 5769 section 2.1) and a padded ChannelData message (section 12.5)}
    static FuzzSeeds seeds() {
        var binding = FuzzSeeds.hex("""
                000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74
                002400046e0001ff80290008932ff9b151263b36000600096576746a3a6836765920202000080014
                9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf""");
        return new FuzzSeeds()
                .add("channelData", "valid-ChannelData.bin", FuzzSeeds.hex("00 4000 0004 01020304"))
                .add("channelData", "valid-StreamFrame.bin", FuzzSeeds.concat(FuzzSeeds.u8(1), binding,
                        FuzzSeeds.hex("4001 0005 0102030405 000000")))
                .add("channelData", "channel-out-of-range.bin", FuzzSeeds.hex("00 5000 0002 0102"));
    }
}
