package com.github.auties00.parley.event;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A listener that leaves its thread's interrupt status set (the usual idiom after catching an
/// `InterruptedException` from a blocking call it made) throws nothing and is not closed, so by the [Subscription]
/// contract it keeps receiving the following events.
@DisplayName("a listener that restores its interrupt status")
@Timeout(30)
class ListenerInterruptStatusTest {
    @Test
    @DisplayName("keeps receiving the following events and stays active")
    void keepsReceiving() throws InterruptedException {
        var source = new EventSource<Integer>();
        var received = new CopyOnWriteArrayList<Integer>();
        var all = new CountDownLatch(3);
        var subscription = source.addListener(event -> {
            received.add(event);
            all.countDown();
            if (event == 1) {
                // a blocking call of the listener was interrupted; it restores the status, as the idiom says
                Thread.currentThread().interrupt();
            }
        }, Thread.ofVirtual().factory());
        source.publish(1);
        source.publish(2);
        source.publish(3);
        all.await(5, TimeUnit.SECONDS);
        assertEquals(List.of(1, 2, 3), received, "the listener stopped after it restored its interrupt status");
        assertTrue(subscription.isActive(), "the subscription went inactive without being closed or throwing");
        subscription.close();
    }
}
