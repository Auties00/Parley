package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.datachannel.DataChannelEvent.*;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// The records of [DataChannelEvent] imported by wildcard, as an exhaustive switch over them is written: no record
/// may share a name with a `java.lang` type, or every unqualified use of either name in this file stops compiling.
@DisplayName("data channel events imported by wildcard")
class DataChannelEventImportTest {
    private static String describe(DataChannelEvent event) {
        return switch (event) {
            case Opened _ -> "opened";
            case BufferedAmountLow _ -> "low";
            case Failed(var cause, _) -> "failed: " + cause.getMessage();
            case Closing _ -> "closing";
            case Closed _ -> "closed";
        };
    }

    @Test
    @DisplayName("switches over every event and still names java.lang.Error unqualified")
    void wildcardImport() {
        assertEquals("failed: boom", describe(new Failed(new IOException("boom"), OptionalInt.empty())));
        try {
            throw new AssertionError("an Error");
        } catch (Error error) {
            assertEquals("an Error", error.getMessage());
        }
    }
}
