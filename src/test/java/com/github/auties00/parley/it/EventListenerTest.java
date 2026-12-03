package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.peer.DtmfSender;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalTrackEvent;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerIceTransportEvent;
import com.github.auties00.parley.peer.RemoteTrackEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The `addListener` of every event source the API exposes, on two connected peers: each listener gets the source's
/// events in order (the first one the events raised before it), on a thread of the connection's configured factory
/// (a local track's on a virtual thread or a named factory), until its subscription is closed.
@DisplayName("event listeners")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class EventListenerTest {
    /// Records what a listener received and wakes the test when a matching event arrives.
    private static final class Recorder<E> {
        final List<E> events = new CopyOnWriteArrayList<>();
        final List<Thread> threads = new CopyOnWriteArrayList<>();

        void accept(E event) {
            threads.add(Thread.currentThread());
            synchronized (this) {
                events.add(event);
                notifyAll();
            }
        }

        synchronized boolean await(Predicate<? super E> predicate) throws InterruptedException {
            var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
            while (events.stream().noneMatch(predicate)) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return false;
                }
                wait(Math.max(1, left / 1_000_000));
            }
            return true;
        }
    }

    /// A factory that marks the threads it creates, so a test can tell they came from it.
    private record CountingFactory(AtomicInteger created, ThreadFactory delegate) implements ThreadFactory {
        CountingFactory() {
            this(new AtomicInteger(), Thread.ofVirtual().name("counted-", 0).factory());
        }

        @Override
        public Thread newThread(Runnable runnable) {
            created.incrementAndGet();
            return delegate.newThread(runnable);
        }
    }

    @Test
    @DisplayName("run on every source: tracks, data channels, DTMF senders and the ICE and DTLS transports")
    void everySource() throws Exception {
        var factoryA = new CountingFactory();
        var factoryB = new CountingFactory();
        try (var a = peer(builder -> builder.threadFactory(factoryA));
             var b = peer(builder -> builder.threadFactory(factoryB))) {
            var track = LocalTrack.audio("mic");
            var localEvents = new Recorder<LocalTrackEvent>();
            var named = new CountingFactory();
            var localSubscription = track.addListener(localEvents::accept, named);
            var virtualEvents = new Recorder<LocalTrackEvent>();
            track.addListener(virtualEvents::accept);
            a.pc.addTrack(track, List.of("stream"));

            var channel = a.pc.createDataChannel("chat");
            var channelEvents = new Recorder<DataChannelEvent>();
            channel.addListener(channelEvents::accept);

            connect(a, b);

            assertTrue(channelEvents.await(DataChannelEvent.Opened.class::isInstance),
                    "the channel listener gets Opened: " + channelEvents.events);
            assertTrue(channelEvents.threads.stream().allMatch(thread -> thread.getName().startsWith("counted-")));

            var dtls = a.pc.getSenders().getFirst().transport().orElseThrow();
            var dtlsEvents = new Recorder<DtlsState>();
            dtls.addListener(dtlsEvents::accept);
            assertTrue(dtlsEvents.await(state -> state == DtlsState.CONNECTED),
                    "the first DTLS listener gets the earlier changes: " + dtlsEvents.events);
            var iceEvents = new Recorder<PeerIceTransportEvent>();
            dtls.iceTransport().addListener(iceEvents::accept);
            assertTrue(iceEvents.await(event -> event instanceof PeerIceTransportEvent.StateChanged(var state)
                    && state == IceTransportState.CONNECTED), "ICE listener: " + iceEvents.events);

            var remote = b.await(PeerConnectionEvent.Track.class, event -> true).receiver().track();
            var remoteEvents = new Recorder<RemoteTrackEvent>();
            remote.addListener(remoteEvents::accept);
            var writer = Thread.ofVirtual().start(() -> {
                for (var index = 0; !Thread.currentThread().isInterrupted(); index++) {
                    track.write(PeerConnectionLoopbackTest.opusFrame(index * 960L));
                    try {
                        Thread.sleep(20);
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            try {
                assertTrue(remoteEvents.await(RemoteTrackEvent.Unmuted.class::isInstance),
                        "the remote track listener gets Unmuted: " + remoteEvents.events);
                assertTrue(remoteEvents.threads.stream().allMatch(thread -> thread.getName().startsWith("counted-")));

                var dtmf = a.pc.getSenders().getFirst().dtmf().orElseThrow();
                var tones = new Recorder<DtmfSender.ToneChange>();
                var tonesSubscription = dtmf.addListener(tones::accept);
                dtmf.insertDtmf("1");
                assertTrue(tones.await(change -> change.tone().isEmpty()), "DTMF listener: " + tones.events);
                assertEquals(Optional.of('1'), tones.events.getFirst().tone());
                tonesSubscription.close();
                tonesSubscription.close();
            } finally {
                writer.interrupt();
                writer.join();
            }

            localSubscription.close();
            var ended = new CountDownLatch(1);
            track.addListener(event -> {
                if (event instanceof LocalTrackEvent.Ended) {
                    ended.countDown();
                }
            });
            track.stop();
            assertTrue(ended.await(5, TimeUnit.SECONDS));
            assertTrue(virtualEvents.await(LocalTrackEvent.Ended.class::isInstance));
            assertTrue(virtualEvents.threads.stream().allMatch(Thread::isVirtual));
            Thread.sleep(50);
            assertTrue(localEvents.events.stream().noneMatch(LocalTrackEvent.Ended.class::isInstance),
                    "a closed subscription receives nothing more: " + localEvents.events);
            assertEquals(1, named.created().get());
            assertTrue(factoryA.created().get() > 0 && factoryB.created().get() > 0);
        }
    }
}
