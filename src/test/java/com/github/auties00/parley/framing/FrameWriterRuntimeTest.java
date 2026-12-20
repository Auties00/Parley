package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the roles a [FrameWriter] starts its threads in when its factory came from a runtime.
@DisplayName("FrameWriter threads with a runtime")
class FrameWriterRuntimeTest {
    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("takes the writer from the runtime's writer role and the watchdog from its timer role")
    void roles() {
        var counted = new CountingRuntime();
        var writer = new FrameWriter(new IdleConnection(), counted.runtime().asSingleFactory(ParleyThreadRole.WRITER),
                MonotonicClock.system(), 4096, Duration.ofSeconds(30), () -> {
        });
        try {
            assertEquals(1, counted.count(ParleyThreadRole.WRITER));
            assertEquals(1, counted.count(ParleyThreadRole.TIMER));
        } finally {
            writer.close();
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("starts both threads from a factory of one role of a runtime")
    void roleFactory() {
        var counted = new CountingRuntime();
        var writer = new FrameWriter(new IdleConnection(), counted.runtime().threads(ParleyThreadRole.WRITER),
                MonotonicClock.system(), 4096, Duration.ofSeconds(30), () -> {
        });
        try {
            assertEquals(2, counted.count(ParleyThreadRole.WRITER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        } finally {
            writer.close();
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("asks a plain factory for both threads, so a factory that counts sees the writer")
    void plainFactory() {
        var created = new AtomicInteger();
        var delegate = Thread.ofVirtual().factory();
        ThreadFactory counting = task -> {
            created.incrementAndGet();
            return delegate.newThread(task);
        };
        var writer = new FrameWriter(new IdleConnection(), counting, MonotonicClock.system(), 4096,
                Duration.ofSeconds(30), () -> {
        });
        try {
            assertEquals(2, created.get());
        } finally {
            writer.close();
        }
    }

    @Test
    @DisplayName("keeps a platform thread a factory made as it is")
    void platformKept() {
        var thread = Thread.ofPlatform().unstarted(() -> {
        });
        assertTrue(FrameWriter.writerThread(thread, () -> {
        }, true) == thread);
    }

    /// A connection that is never written to and never read.
    private static final class IdleConnection implements StreamConnection {
        @Override
        public int write(ByteBuffer source) {
            var written = source.remaining();
            source.position(source.limit());
            return written;
        }

        @Override
        public int read(ByteBuffer destination) {
            return -1;
        }

        @Override
        public boolean isOpen() {
            return true;
        }

        @Override
        public void close() {
        }

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress(0);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return new InetSocketAddress(0);
        }
    }
}
