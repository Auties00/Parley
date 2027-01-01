package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.Fuzz;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The judge of the fuzz targets' `internal_error` rule ([Fuzz#check(String,Exception)]): an `internal_error` this side
/// raised fails a run, one the peer sent does not. It sits in the DTLS package because only that package creates a
/// [DtlsException] for an alert the peer sent.
@DisplayName("Fuzz.check on DTLS alerts")
class FuzzAlertCheckTest {
    @Test
    @DisplayName("fails an internal_error this side raised, sent or not")
    void localInternalError() {
        assertThrows(AssertionError.class, () -> Fuzz.check("FuzzAlertCheckTest.local",
                new DtlsException(DtlsAlert.INTERNAL_ERROR, "failed internally")));
        assertThrows(AssertionError.class, () -> Fuzz.check("FuzzAlertCheckTest.local",
                new DtlsException(DtlsAlert.INTERNAL_ERROR, false, "failed internally", null)));
    }

    @Test
    @DisplayName("accepts an internal_error the peer sent, and any other alert of either side")
    void otherAlerts() {
        assertDoesNotThrow(() -> Fuzz.check("FuzzAlertCheckTest.remote",
                new DtlsException(DtlsAlert.INTERNAL_ERROR, true, "the peer sent fatal alert 80", null)));
        assertDoesNotThrow(() -> Fuzz.check("FuzzAlertCheckTest.remote",
                new DtlsException(DtlsAlert.DECODE_ERROR, true, "the peer sent fatal alert 50", null)));
        assertDoesNotThrow(() -> Fuzz.check("FuzzAlertCheckTest.local",
                new DtlsException(DtlsAlert.DECODE_ERROR, "bad message")));
    }
}
