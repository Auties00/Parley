package com.github.auties00.parley.stacks;

import com.github.auties00.parley.datachannel.DataChannel;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The data channel scenarios of [PeerStackInterop] against libdatachannel, whose SCTP is usrsctp, the engine of
/// Firefox, written independently of the dcSCTP line Parley's SCTP descends from; plus stream resets that cross data
/// in flight, where usrsctp may answer a reset "in progress" and perform it later (RFC 6525 section 5.2.2).
/// libdatachannel reports its selected pair but not its ICE role.
@DisplayName("libdatachannel interop")
class LibdatachannelInteropTest extends PeerStackInterop {
    @Override
    Stack stack() {
        return Stack.LIBDATACHANNEL;
    }

    @Override
    boolean reportsIceRole() {
        return false;
    }

    @Override
    boolean reportsSelectedPair() {
        return true;
    }

    @Override
    void stackCases(List<DynamicTest> cases) {
        cases.add(test("reset-crossing-data/parley-closes", java.util.Set.of("sctp.reset-crossing-data.parley-closes"),
                id -> resetsCrossData(id, true)));
        cases.add(test("reset-crossing-data/stack-closes", java.util.Set.of("sctp.reset-crossing-data.stack-closes"),
                id -> resetsCrossData(id, false)));
    }

    /// Eight negotiated channels carry bursts both ways while one side closes all of them at once, so each reset
    /// meets data still in flight: every message sent before the close arrives (the reset takes effect after the
    /// last TSN sent before it, RFC 6525 section 5.2.2), every channel closes on both sides, and eight new channels
    /// opened on the same stream ids carry only their own messages.
    void resetsCrossData(String id, boolean parleyCloses) throws Exception {
        try (var session = connected(id, Offerer.PARLEY)) {
            var count = 8;
            var old = new ArrayList<DataChannel>();
            for (var index = 0; index < count; index++) {
                var kind = new Kind("negotiated", true, Optional.empty(), Optional.empty(), "",
                        Optional.of(20 + index));
                var label = "old-" + index;
                old.add(session.parley().createDataChannel(label, kind.init()));
                session.driver().call("created", "channel", kind.fields(label));
            }
            for (var index = 0; index < count; index++) {
                assertTrue(old.get(index).awaitOpen(ParleyEnd.TIMEOUT), "old-" + index + " did not open");
                awaitStackOpen(session, "old-" + index);
            }
            var bursts = new ArrayList<List<Payload>>();
            for (var index = 0; index < count; index++) {
                var burst = new ArrayList<Payload>();
                for (var message = 0; message < 10; message++) {
                    burst.add(Payload.generated(false, 2000 + message, 1000 + index * 16 + message));
                }
                bursts.add(burst);
                var label = StackDriver.text("old-" + index);
                for (var payload : burst) {
                    if (parleyCloses) {
                        ParleyEnd.send(old.get(index), payload);
                    } else {
                        session.driver().send("send", concat(new String[]{"label", label}, payload.fields()));
                    }
                }
            }
            for (var index = 0; index < count; index++) {
                if (parleyCloses) {
                    old.get(index).close();
                } else {
                    session.driver().send("close", "label", StackDriver.text("old-" + index));
                }
            }
            for (var index = 0; index < count; index++) {
                var label = "old-" + index;
                if (parleyCloses) {
                    var reported = session.driver().awaitCount("message", labelled(label), bursts.get(index).size(),
                            StackDriver.TIMEOUT);
                    var got = new ArrayList<Payload>();
                    for (var event : reported) {
                        got.add(identify(event, bursts.get(index)));
                    }
                    assertEquals(bursts.get(index), got, "the stack received " + label + " before its close");
                } else {
                    assertEquals(bursts.get(index), session.parley().awaitMessages(label, bursts.get(index).size(),
                            ParleyEnd.TIMEOUT), "Parley received " + label + " before its close");
                }
                session.driver().awaitAny("closed", labelled(label), CLOSE_BOUND);
                assertTrue(old.get(index).awaitClosed(CLOSE_BOUND), label + " did not close on Parley's side");
            }
            // Once every old channel closed and a quiet period passed, nothing more may have arrived on any of them
            Thread.sleep(QUIET);
            for (var index = 0; index < count; index++) {
                var label = "old-" + index;
                var stackGot = new ArrayList<Payload>();
                for (var event : session.driver().lines("message", labelled(label))) {
                    stackGot.add(identify(event, bursts.get(index)));
                }
                assertEquals(parleyCloses ? bursts.get(index) : List.of(), stackGot,
                        "everything the stack received on " + label);
                assertEquals(parleyCloses ? List.of() : bursts.get(index), session.parley().messages(label),
                        "everything Parley received on " + label);
            }
            for (var index = 0; index < count; index++) {
                var kind = new Kind("negotiated", true, Optional.empty(), Optional.empty(), "",
                        Optional.of(20 + index));
                var label = "new-" + index;
                var channel = session.parley().createDataChannel(label, kind.init());
                session.driver().call("created", "channel", kind.fields(label));
                assertTrue(channel.awaitOpen(ParleyEnd.TIMEOUT), label + " did not open");
                awaitStackOpen(session, label);
                var toStack = Payload.generated(true, 50, 2000 + index);
                var toParley = Payload.generated(false, 50, 2100 + index);
                ParleyEnd.send(channel, toStack);
                session.driver().call("sent", "send", concat(new String[]{"label", StackDriver.text(label)},
                        toParley.fields()));
                var reported = session.driver().awaitCount("message", labelled(label), 1, StackDriver.TIMEOUT);
                assertTrue(toStack.matches(reported.getFirst()), label + " carried another message to the stack: "
                        + reported.getFirst().fields());
                assertEquals(List.of(toParley), session.parley().awaitMessages(label, 1, ParleyEnd.TIMEOUT),
                        label + " carried another message to Parley");
            }
            Thread.sleep(QUIET);
            for (var index = 0; index < count; index++) {
                var label = "new-" + index;
                assertEquals(1, session.driver().lines("message", labelled(label)).size(), label
                        + " delivered more than its own message to the stack");
                assertEquals(1, session.parley().messages(label).size(), label
                        + " delivered more than its own message to Parley");
            }
            compared(id, "sctp.reset-crossing-data." + (parleyCloses ? "parley" : "stack") + "-closes",
                    "usrsctp: its receive and closed events, RFC 6525 5.2.2");
        }
    }
}
