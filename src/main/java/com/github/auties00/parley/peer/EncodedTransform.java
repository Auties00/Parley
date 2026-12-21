package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;

import java.util.function.Consumer;

/// A transformation of encoded frames between the application and the network, the W3C encoded transform.
///
/// On a sender it runs on every frame after the application writes it and before packetization; on a receiver it runs
/// on every assembled frame before the application reads it. End-to-end encryption such as SFrame is its typical use:
/// the sender's transform encrypts the payload and the receiver's decrypts it, while RTP headers stay readable for
/// SFUs.
///
/// {@snippet lang = java :
/// sender.setTransform((frame, output) -> output.accept(frame.withData(sframe.encrypt(frame.data()))));
/// receiver.setTransform((frame, output) -> sframe.tryDecrypt(frame.data())
///         .ifPresent(data -> output.accept(frame.withData(data))));   // a frame that fails to decrypt is dropped
/// }
///
/// A transform that works on the bytes in place and hands each frame back at once, such as a per-frame or per-packet
/// cipher with a fixed overhead, goes on
/// [RtpSender#setFrameTransform(com.github.auties00.parley.rtp.session.FrameTransform)] and
/// [RtpReceiver#setFrameTransform(com.github.auties00.parley.rtp.session.FrameTransform)] instead, which hand it to
/// the RTP streams, frame assemblers and playout buffers underneath, without a frame copy per transform call on the
/// audio send path.
///
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
@FunctionalInterface
public interface EncodedTransform {
    /// Transforms one frame, handing the result to `output`.
    ///
    /// The transform may call `output` zero times (dropping the frame), once, or several times, and may call it
    /// from any thread, now or later; calls after the sender or receiver stopped are ignored. The transform itself
    /// runs on the thread that writes or assembles the frame, so it must not block for long; a receiver calls it for
    /// one frame at a time, in delivery order, even across a change of the payload type the peer sends, so a stateful
    /// receive transform needs no synchronization of its own. A receive transform runs while that receiver's frame
    /// delivery is serialized but holds no lock of the connection, so it may call the receiver's API, such as
    /// [RtpReceiver#getStats()] or [RtpReceiver#setJitterBufferTarget(java.time.Duration)]. A transform that throws
    /// drops the frame, which the sender or receiver counts in its `transformFailures()`.
    ///
    /// @param frame  the frame
    /// @param output where the transformed frames go
    void transform(EncodedFrame frame, Consumer<? super EncodedFrame> output);
}
