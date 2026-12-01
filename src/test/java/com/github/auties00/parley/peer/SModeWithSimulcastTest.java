package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// An S scalability mode sends every spatial layer on one SSRC, so webrtc-svc sections 4.2.1 and 4.2.2 refuse an
/// active S-mode encoding beside another active encoding in `addTransceiver` and `setParameters`.
@DisplayName("an S scalability mode on a simulcast sender")
class SModeWithSimulcastTest {
    @Test
    @DisplayName("addTransceiver refuses an active S-mode encoding beside another active encoding")
    void addTransceiver() {
        var peer = Peers.peer();
        try {
            assertThrows(OperationErrorException.class, () -> peer.pc().addTransceiver(MediaKind.VIDEO,
                    TransceiverInit.builder().sendEncodings(List.of(
                            Encoding.ofRid("h").withScalabilityMode("S2T1"),
                            Encoding.ofRid("l").withScaleResolutionDownBy(2))).build()),
                    "two active simulcast encodings, one of them in the S mode S2T1, were accepted");
        } finally {
            peer.pc().close();
        }
    }

    @Test
    @DisplayName("addTransceiver accepts an active S-mode encoding whose other encodings are inactive")
    void inactiveOthers() {
        var peer = Peers.peer();
        try {
            assertDoesNotThrow(() -> peer.pc().addTransceiver(MediaKind.VIDEO,
                    TransceiverInit.builder().sendEncodings(List.of(
                            Encoding.ofRid("h").withScalabilityMode("S2T1"),
                            Encoding.ofRid("l").withActive(false))).build()));
        } finally {
            peer.pc().close();
        }
    }

    @Test
    @DisplayName("setParameters refuses an S mode on an encoding of a simulcast sender whose encodings are active")
    void setParameters() {
        var peer = Peers.peer();
        try {
            var sender = peer.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder().sendEncodings(List.of(
                    Encoding.ofRid("h"), Encoding.ofRid("l").withScaleResolutionDownBy(2))).build()).sender();
            var parameters = sender.getParameters();
            var encodings = List.of(parameters.encodings().getFirst().withScalabilityMode("S3T3"),
                    parameters.encodings().getLast());
            assertThrows(InvalidModificationException.class,
                    () -> sender.setParameters(parameters.withEncodings(encodings)),
                    "an S3T3 encoding beside another active simulcast encoding was accepted");
        } finally {
            peer.pc().close();
        }
    }
}
