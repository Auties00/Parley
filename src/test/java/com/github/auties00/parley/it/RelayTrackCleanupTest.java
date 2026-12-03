package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalTrackEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The cleanup of the README's SFU relay: a forwarded track outlives the subscriber connection it feeds, so the
/// thread reading its events ends only once the track itself is closed.
@DisplayName("SFU relay cleanup")
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class RelayTrackCleanupTest {
    @Test
    @DisplayName("closing the subscriber leaves the relay's event reader parked; closing the relay ends it")
    void relayOutlivesSubscriber() throws Exception {
        var seen = new CopyOnWriteArrayList<LocalTrackEvent>();
        Thread reader;
        try (var relay = LocalTrack.forwarded("relay", MediaKind.VIDEO)) {
            try (var subscriber = peer()) {
                subscriber.pc.addTrack(relay, List.of("stream"));
                reader = Thread.ofVirtual().start(() -> {
                    try (var events = relay.events()) {
                        for (var event : events) {
                            seen.add(event);
                        }
                    }
                });
            }
            assertFalse(reader.join(Duration.ofMillis(200)), "the reader outlives the subscriber");
            assertFalse(relay.isEnded(), "closing a connection never ends a local track");
        }
        assertTrue(reader.join(Duration.ofSeconds(5)), "closing the relay ends its event reader");
        assertInstanceOf(LocalTrackEvent.Ended.class, seen.getLast());
    }
}
