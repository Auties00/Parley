package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.InstantSource;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/// Covers what an [RtpSession] takes from the runtime of its builder, and the settings that win over it.
@DisplayName("RtpSession with a runtime")
class RtpSessionRuntimeTest {
    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("takes the runtime's wall clock and starts its timer on the runtime's timer role")
    void fromRuntime() {
        var wall = InstantSource.fixed(Instant.EPOCH);
        var counted = new CountingRuntime(ParleyRuntime.builder().wallClock(wall));
        try (var session = RtpSession.builder(new NullTransport()).runtime(counted.runtime()).build()) {
            assertSame(wall, session.wallClock());
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("keeps a wall clock and a factory set on the builder, whatever the order of the calls")
    void explicitWins() {
        var runtimeWall = InstantSource.fixed(Instant.EPOCH);
        var ownWall = InstantSource.fixed(Instant.EPOCH.plusSeconds(60));
        var created = new AtomicInteger();
        var delegate = Thread.ofVirtual().factory();
        ThreadFactory own = task -> {
            created.incrementAndGet();
            return delegate.newThread(task);
        };
        var counted = new CountingRuntime(ParleyRuntime.builder().wallClock(runtimeWall));
        try (var before = RtpSession.builder(new NullTransport()).wallClock(ownWall).threadFactory(own)
                .runtime(counted.runtime()).build();
             var after = RtpSession.builder(new NullTransport()).runtime(counted.runtime()).wallClock(ownWall)
                     .threadFactory(own).build()) {
            assertSame(ownWall, before.wallClock());
            assertSame(ownWall, after.wallClock());
            assertEquals(2, created.get());
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        }
    }

    /// A transport that sends nothing anywhere.
    private static final class NullTransport implements SessionTransport {
        @Override
        public void sendRtp(ByteBuffer plainRtp) {
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) {
        }

        @Override
        public void setRtpReceiver(PacketReceiver receiver) {
        }

        @Override
        public void setRtcpReceiver(PacketReceiver receiver) {
        }

        @Override
        public int protectionOverhead() {
            return 0;
        }
    }
}
