package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Checks `RtpSender.setParameters` and `addTransceiver` against the 36 modes of the webrtc-svc table on a video
/// sender that may send VP9 and AV1, which carry every spatial mode, `L3T1_KEY` included, and that the `_KEY`
/// variants the table does not list are refused.
///
/// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
@DisplayName("the webrtc-svc scalability mode table")
class ScalabilityModeTableTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"L1T1", "L1T2", "L1T3", "L2T1", "L2T2", "L2T3", "L3T1", "L3T2", "L3T3", "L2T1h", "L2T2h",
            "L2T3h", "L3T1h", "L3T2h", "L3T3h", "S2T1", "S2T2", "S2T3", "S2T1h", "S2T2h", "S2T3h", "S3T1", "S3T2",
            "S3T3", "S3T1h", "S3T2h", "S3T3h", "L2T2_KEY", "L2T2_KEY_SHIFT", "L2T3_KEY", "L2T3_KEY_SHIFT", "L3T1_KEY",
            "L3T2_KEY", "L3T2_KEY_SHIFT", "L3T3_KEY", "L3T3_KEY_SHIFT"})
    @DisplayName("setParameters and addTransceiver accept every mode of the table on a sender that may send VP9")
    void tableMode(String mode) {
        var peer = Peers.peer();
        try {
            var sender = peer.pc().addTransceiver(MediaKind.VIDEO).sender();
            var parameters = sender.getParameters();
            assertDoesNotThrow(() -> sender.setParameters(parameters.withEncodings(List.of(
                    parameters.encodings().getFirst().withScalabilityMode(mode)))),
                    "setParameters refuses " + mode + ", a mode of the webrtc-svc table, on a sender that may send "
                            + "VP9 and AV1");
            assertEquals(mode, sender.getParameters().encodings().getFirst().scalabilityMode().orElseThrow());
            assertDoesNotThrow(() -> peer.pc().addTransceiver(MediaKind.VIDEO, TransceiverInit.builder()
                            .sendEncodings(List.of(Encoding.defaults().withScalabilityMode(mode))).build()),
                    "addTransceiver refuses " + mode + ", a mode of the webrtc-svc table");
        } finally {
            peer.pc().close();
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"L2T1_KEY", "L3T1_KEY_SHIFT", "L2T1_KEY_SHIFT", "S3T1_KEY"})
    @DisplayName("setParameters refuses a _KEY variant the table does not list")
    void unlistedKeyMode(String mode) {
        var peer = Peers.peer();
        try {
            var sender = peer.pc().addTransceiver(MediaKind.VIDEO).sender();
            var parameters = sender.getParameters();
            assertThrows(InvalidModificationException.class, () -> sender.setParameters(parameters.withEncodings(List.of(
                    parameters.encodings().getFirst().withScalabilityMode(mode)))));
        } finally {
            peer.pc().close();
        }
    }
}
