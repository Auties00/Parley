package com.github.auties00.parley.transport;

import com.github.auties00.parley.timeout.Timeouts;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The `DtlsConfig` a DTLS-SRTP establishment builds refuses a first retransmission timeout above
/// `Timeouts.MAX_SETTING`, so the builder must refuse it too: accepted there, it made the first establishment throw
/// after claiming the transport, which closed it.
@DisplayName("MediaTransport dtlsInitialRetransmit")
class DtlsInitialRetransmitUpperBoundTest {
    @Test
    @DisplayName("refuses a timeout above one day up front")
    void aboveOneDay() {
        assertThrows(IllegalArgumentException.class,
                () -> MediaTransport.builder().dtlsInitialRetransmit(Timeouts.MAX_SETTING.plusNanos(1)));
    }

    @Test
    @DisplayName("accepts exactly one day")
    void exactlyOneDay() {
        assertDoesNotThrow(() -> MediaTransport.builder().dtlsInitialRetransmit(Timeouts.MAX_SETTING));
    }
}
