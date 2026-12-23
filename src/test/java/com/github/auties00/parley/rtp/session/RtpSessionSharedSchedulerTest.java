package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MemoryDatagramPath;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.transport.PlainRtpTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.SplittableRandom;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An RTP session given a runtime scheduler runs its report timer as tasks there: under a deterministic scheduler
/// and a fixed random source, the reports leave at the same simulated times on every run, and none leaves while the
/// clock stands still.
@DisplayName("RtpSession on a runtime scheduler")
@Timeout(60)
class RtpSessionSharedSchedulerTest {
    /// A path that records the clock reading of every datagram it sends.
    private record Recording(DatagramTransport delegate, DeterministicScheduler scheduler, List<Long> times)
            implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            times.add(scheduler.nanos());
            delegate.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return delegate.maxDatagramSize();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }

    /// {@return the send times, relative to the start, of the reports a session sends in 30 simulated seconds}
    private static List<Long> reportTimes() throws InterruptedException {
        var scheduler = Scheduler.deterministic();
        var timerThreads = new AtomicInteger();
        var runtime = ParleyRuntime.builder()
                .scheduler(scheduler)
                .threads(ParleyThreadRole.TIMER, task -> {
                    timerThreads.incrementAndGet();
                    return Thread.ofVirtual().unstarted(task);
                })
                .build();
        var link = MemoryDatagramPath.pair("rtp");
        var times = Collections.synchronizedList(new ArrayList<Long>());
        var start = scheduler.nanos();
        var transport = PlainRtpTransport.over(new Recording(link[0], scheduler, times));
        var session = RtpSession.builder(transport)
                .runtime(runtime)
                // seed: the test compares two runs, which must draw the same report intervals
                .random(new SplittableRandom(7))
                .localSsrc(1234)
                .cname("deterministic")
                .build();
        try {
            Thread.sleep(300);
            assertEquals(List.of(), times, "a report left while the deterministic clock stood still");
            scheduler.advance(Duration.ofSeconds(30));
            assertEquals(0, timerThreads.get(), "the session started a timer thread beside the scheduler");
        } finally {
            session.close();
            transport.close();
        }
        assertEquals(0, scheduler.pendingTasks(), "a closed session left tasks on the shared scheduler");
        var relative = new ArrayList<Long>();
        synchronized (times) {
            for (var time : times) {
                relative.add(time - start);
            }
        }
        return relative;
    }

    @Test
    @DisplayName("sends its reports at the same simulated times on every run")
    void repeatable() throws InterruptedException {
        var first = reportTimes();
        var second = reportTimes();
        assertTrue(first.size() >= 4, "too few reports in 30 simulated seconds: " + first);
        assertEquals(first, second);
    }
}
