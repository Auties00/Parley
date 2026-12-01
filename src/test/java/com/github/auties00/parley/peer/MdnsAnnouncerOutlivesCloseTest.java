package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.HostCandidatePolicy;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that [PeerConnection#close()] releases the threads of its mDNS responder: with
/// [HostCandidatePolicy#MDNS], each registered `.local` name has a thread that waits a second before each of its two
/// announcements, and the close must end it rather than leave it waiting.
@DisplayName("mDNS announcer threads after close")
@Timeout(60)
class MdnsAnnouncerOutlivesCloseTest {
    /// A virtual-thread factory that remembers every thread it made.
    private static final class TrackingFactory implements ThreadFactory {
        final Set<Thread> threads = ConcurrentHashMap.newKeySet();
        final AtomicInteger counter = new AtomicInteger();

        @Override
        public Thread newThread(Runnable task) {
            var thread = Thread.ofVirtual().name("tracked-" + counter.incrementAndGet()).unstarted(task);
            threads.add(thread);
            return thread;
        }

        List<String> alive() {
            return threads.stream().filter(Thread::isAlive)
                    .map(thread -> thread.getName() + " " + List.of(thread.getStackTrace()).subList(0,
                            Math.min(6, thread.getStackTrace().length)))
                    .toList();
        }
    }

    @Test
    @DisplayName("no thread of the connection is alive shortly after close() returned, with mDNS host candidates")
    void noThreadAfterClose() throws Exception {
        var threads = new TrackingFactory();
        var pc = PeerConnection.create(Configuration.builder()
                .hostCandidatePolicy(HostCandidatePolicy.MDNS)
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .threadFactory(threads)
                .build());
        pc.addTransceiver(MediaKind.AUDIO);
        pc.setLocalDescription(pc.createOffer());
        assertTrue(pc.awaitIceGatheringComplete(Duration.ofSeconds(10)));
        assertTrue(pc.localDescription().orElseThrow().sdp().contains(".local"),
                "the offer carries no mDNS candidate, so no name was registered");
        pc.close();
        // far less than the one second an announcer sleeps, far more than a thread needs to end once released
        Thread.sleep(300);
        var alive = threads.alive();
        assertTrue(alive.isEmpty(), "threads still alive 300 ms after close() returned: " + alive);
    }
}
