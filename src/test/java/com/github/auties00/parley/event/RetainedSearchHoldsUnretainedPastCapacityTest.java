package com.github.auties00.parley.event;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the drops of a full [EventStream] after a search found every queued event retained: an event the source
/// did not retain when it was queued is still dropped one for one, and once the retention ends the stream goes back
/// to its capacity.
@DisplayName("event streams after a search found every queued event retained")
class RetainedSearchHoldsUnretainedPastCapacityTest {
    private static List<Integer> drain(EventStream<Integer> stream) throws InterruptedException {
        var events = new ArrayList<Integer>();
        while (true) {
            var next = stream.next(java.time.Duration.ZERO);
            if (next.isEmpty()) {
                return events;
            }
            events.add(next.get());
        }
    }

    @Test
    @DisplayName("a full stream drops its oldest unretained event while the retained ones fill it")
    void unretainedDroppedWhileRetainedFill() throws InterruptedException {
        var source = new EventSource<Integer>(4, 4, event -> Optional.empty(), event -> event < 0);
        var stream = source.open();
        for (var event = -1; event >= -4; event--) {
            source.publish(event);
        }
        for (var event = 1; event <= 10; event++) {
            source.publish(event);
        }
        // the four retained events fill the stream, so each unretained event is the oldest droppable one when the
        // next is published, and only the newest stays
        assertEquals(List.of(-1, -2, -3, -4, 10), drain(stream),
                "the stream kept unretained events past its capacity of 4 although each newer publication found an "
                        + "older unretained one to drop");
    }

    @Test
    @DisplayName("once no event is retained the stream holds at most its capacity again")
    void boundedOnceRetentionEnds() throws InterruptedException {
        var keep = new AtomicBoolean(true);
        var source = new EventSource<Integer>(4, 4, event -> Optional.empty(), event -> event < 0 && keep.get());
        var stream = source.open();
        for (var event = -1; event >= -4; event--) {
            source.publish(event);
        }
        source.publish(1);
        // the objects the retained events hand over are no longer in use
        keep.set(false);
        for (var event = 2; event <= 17; event++) {
            source.publish(event);
        }
        var held = drain(stream);
        assertEquals(List.of(14, 15, 16, 17), held,
                "with nothing retained the stream of capacity 4 still held " + held.size() + " events");
        assertEquals(17, stream.dropped(), "21 events published, 4 delivered");
    }
}
