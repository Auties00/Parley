package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The channel event listener a connection's configuration names: the connection calls it on a thread of its own,
/// so it may block and call back into the channel without stalling the association.
@DisplayName("the configured channel event listener")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ConfigurationChannelListenerTest {
    private static final Duration WAIT = Duration.ofSeconds(5);

    @Test
    @DisplayName("may block and send on the channel while the association keeps delivering messages")
    void mayBlock() throws Exception {
        var release = new CountDownLatch(1);
        var threads = new CopyOnWriteArrayList<Thread>();
        var events = new CopyOnWriteArrayList<DataChannelEvent>();
        var listenerFailure = new AtomicReference<Throwable>();
        var config = SctpConfig.defaults().withChannelEventListener((channel, event) -> {
            threads.add(Thread.currentThread());
            events.add(event);
            if (event instanceof DataChannelEvent.Opened) {
                try {
                    // Longer than every wait of the test, so an inline call would stall the reader past them
                    release.await(40, TimeUnit.SECONDS);
                    channel.send("from the listener");
                } catch (InterruptedException | IOException | RuntimeException exception) {
                    listenerFailure.set(exception);
                }
            }
        });
        try (var a = peer();
             var b = peer(builder -> builder
                     .threadFactory(Thread.ofVirtual().name("configured-", 0).factory())
                     .dataChannels(config))) {
            var sent = a.pc.createDataChannel("chat");
            connect(a, b);
            var start = System.nanoTime();
            assertTrue(sent.awaitOpen(WAIT), "the offerer's channel opened");
            var received = b.await(PeerConnectionEvent.RemoteDataChannel.class, _ -> true).channel();
            sent.send("hello");
            assertEquals(Optional.of(new DataChannelMessage.Text("hello")), received.receive(WAIT),
                    "a message arrives while the listener blocks");
            var elapsed = Duration.ofNanos(System.nanoTime() - start);
            assertTrue(elapsed.compareTo(WAIT) < 0, "the blocked listener held nothing back, took " + elapsed);
            assertEquals(1, release.getCount(), "the listener was still blocked");

            release.countDown();
            assertEquals(Optional.of(new DataChannelMessage.Text("from the listener")), sent.receive(WAIT),
                    "the listener sent on its channel");
            assertNull(listenerFailure.get());
            assertTrue(events.stream().anyMatch(DataChannelEvent.Opened.class::isInstance), "events: " + events);
            assertTrue(threads.stream().allMatch(thread -> thread.getName().startsWith("configured-")),
                    "the listener runs on the connection's thread factory: " + List.copyOf(threads));
        } finally {
            release.countDown();
        }
    }
}
