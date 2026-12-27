package com.github.auties00.parley.turn;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.util.stream.Stream;

/// The literals of RFC 8656 a TURN client keeps: the refresh intervals of its permissions, channels and allocations
/// against the lifetimes the server grants, and the channel numbers a ChannelData message may carry.
///
/// The refresh intervals are those a client connected without explicit timers runs with; the channel numbers are
/// found by offering every number from `0x3000` to `0x6000` in a ChannelData header (RFC 8656 section 12.4: the
/// channel number, then the 16-bit length of the data) and seeing which the client takes for one.
@DisplayName("TURN literals")
class TurnLiteralsTest {
    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(TurnLiteralsTest.class, Probes.of()
                .value("turn.permission.refresh", () -> TurnTimers.DEFAULT.permissionRefresh())
                .value("turn.channel.refresh", () -> TurnTimers.DEFAULT.channelRefresh())
                .value("turn.allocation.margin", () -> TurnTimers.DEFAULT.allocationMargin())
                .value("turn.channel.min", () -> channelRange()[0])
                .value("turn.channel.max", () -> channelRange()[1]));
    }

    /// {@return the smallest and largest channel number a ChannelData header is read with}
    private static int[] channelRange() {
        var low = -1;
        var high = -1;
        for (var channel = 0x3000; channel <= 0x6000; channel++) {
            var header = ByteBuffer.allocate(8).putShort((short) channel).putShort((short) 4).putInt(0).flip();
            if (ChannelData.isChannelData(header)) {
                if (low < 0) {
                    low = channel;
                }
                high = channel;
            }
        }
        return new int[]{low, high};
    }
}
