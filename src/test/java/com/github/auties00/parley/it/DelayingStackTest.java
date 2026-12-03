package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// The delaying harness itself: what [DelayingStack] promises the scenarios that run over it.
@DisplayName("a delaying stack")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DelayingStackTest {
    @ParameterizedTest(name = "{0} ms jitter")
    @ValueSource(ints = {0, 1, 10})
    @DisplayName("delivers an endpoint's datagrams in the order they were sent")
    void keepsOrder(int jitterMillis) throws Exception {
        var stack = DelayingStack.over(LoopbackOnlyStack.create(), Duration.ofMillis(10),
                Duration.ofMillis(jitterMillis), 0, 5);
        var loopback = InetAddress.getLoopbackAddress();
        try (var sender = stack.bindUdp(new InetSocketAddress(loopback, 0));
             var receiver = stack.bindUdp(new InetSocketAddress(loopback, 0))) {
            // bursts of 8 share one due time whenever a datagram draws less jitter than the one before it
            var count = 4000;
            var failure = new AtomicReference<Exception>();
            var sending = Thread.ofVirtual().start(() -> {
                try {
                    for (var index = 0; index < count; index++) {
                        sender.send(ByteBuffer.allocate(4).putInt(0, index), receiver.localAddress());
                        if (index % 8 == 7) {
                            Thread.sleep(2);
                        }
                    }
                } catch (Exception exception) {
                    failure.set(exception);
                }
            });
            var late = 0;
            var last = -1;
            var buffer = ByteBuffer.allocate(16);
            for (var received = 0; received < count; received++) {
                buffer.clear();
                receiver.receive(buffer);
                var index = buffer.getInt(0);
                if (index < last) {
                    late++;
                } else {
                    last = index;
                }
            }
            sending.join();
            assertNull(failure.get());
            assertEquals(0, late, "datagrams that arrived after a later one, of " + count);
        }
    }
}
