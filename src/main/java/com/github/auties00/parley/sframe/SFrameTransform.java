package com.github.auties00.parley.sframe;

import com.github.auties00.parley.rtp.session.FrameTransform;

import java.nio.ByteBuffer;
import java.util.Objects;

/// A [FrameTransform] that encrypts or decrypts with an [SFrameContext], so SFrame protects the media of RTP streams
/// end to end.
///
/// An encrypting transform seals each frame or payload under one key identifier, which [#setKeyId(long)] switches for
/// a key rotation; a decrypting transform opens what any key of its context sealed and drops the rest. Neither adds
/// metadata: the ciphertext authenticates its own header and nothing of the RTP packet around it.
///
/// {@snippet lang = java :
/// var encryptor = SFrameTransform.encrypting(senderContext, 7);
/// sender.setFrameTransform(encryptor);                                    // an RtpSender of a peer connection
/// receiver.setFrameTransform(SFrameTransform.decrypting(receiverContext)); // the RtpReceiver on the other side
/// }
///
/// # Where it runs
///
/// The same transform works at both levels a [FrameTransform] runs at:
///
/// - **per packet**, on each payload: [com.github.auties00.parley.rtp.session.RtpSendStream#setPacketTransform(FrameTransform)]
///   and [com.github.auties00.parley.rtp.session.RtpReceiveStream#setPacketTransform(FrameTransform)], or the playout
///   buffer of the `jitter` package on the receiving side. This is the form for audio, whose frame is one packet, and
///   for video whose payload format reads the frame (VP8, VP9, H.264, H.265, AV1): the format packetizes the plain
///   frame and SFrame seals each payload behind it.
/// - **per frame**, before packetization:
///   [com.github.auties00.parley.rtp.session.RtpSendStream#setFrameTransform(FrameTransform)], and once a frame is
///   assembled by the frame assembler of the `jitter` package. SFrame seals the whole frame, the codec's own bytes
///   included, so the payload format must read nothing of it: the passthrough format Parley uses for a codec it has
///   no format for, or a [custom format][com.github.auties00.parley.payload.CustomPayloadFormat]. Per frame costs one
///   header and tag per frame rather than per packet (RFC 9605 Appendix B).
///
/// A peer connection's [RtpSender][com.github.auties00.parley.peer.RtpSender] runs the transform per packet on audio
/// and per frame on video, and its [RtpReceiver][com.github.auties00.parley.peer.RtpReceiver] opens it where the
/// sender sealed it; so on a peer connection SFrame protects audio of any codec and video of a codec negotiated with
/// the passthrough format.
///
/// # Failures
///
/// A decrypting transform drops a frame that does not decrypt, which the stream or jitter buffer counts as a
/// transform drop and the context counts by reason ([SFrameContext#statistics()]). An encrypting transform throws when
/// its key identifier has no encryption key in the context, or the key used its last counter: on a send stream the
/// exception reaches the caller of the send, and nothing of the frame is sent.
///
/// # Threading
///
/// A transform is thread-safe, as its context is; one decrypting transform may serve every receive stream of a
/// session.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html RFC 9605: Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media
public final class SFrameTransform implements FrameTransform {
    /// The context that encrypts or decrypts.
    private final SFrameContext context;

    /// Whether the transform encrypts; otherwise it decrypts.
    private final boolean encrypting;

    /// The room the transform declares before and after the bytes, constant.
    private final int headroom;

    /// The room the transform declares after the bytes, constant.
    private final int tailroom;

    /// The key identifier an encrypting transform seals under.
    private volatile long keyId;

    private SFrameTransform(SFrameContext context, boolean encrypting, long keyId) {
        this.context = Objects.requireNonNull(context, "context cannot be null");
        this.encrypting = encrypting;
        this.headroom = encrypting ? context.headroom() : 0;
        this.tailroom = encrypting ? context.tailroom() : 0;
        this.keyId = keyId;
    }

    /// {@return a transform that encrypts every frame or payload under the encryption key of `keyId` in `context`}
    ///
    /// The key need not exist yet; a frame sent before it does throws.
    ///
    /// @param context the context
    /// @param keyId   the key identifier, unsigned
    public static SFrameTransform encrypting(SFrameContext context, long keyId) {
        return new SFrameTransform(context, true, keyId);
    }

    /// {@return a transform that decrypts every frame or payload with the decryption keys of `context`}
    ///
    /// @param context the context
    public static SFrameTransform decrypting(SFrameContext context) {
        return new SFrameTransform(context, false, 0);
    }

    /// {@return the context}
    public SFrameContext context() {
        return context;
    }

    /// {@return whether the transform encrypts; otherwise it decrypts}
    public boolean isEncrypting() {
        return encrypting;
    }

    /// {@return the key identifier the transform encrypts under, unsigned}
    ///
    /// @throws IllegalStateException if the transform decrypts
    public long keyId() {
        checkEncrypting();
        return keyId;
    }

    /// Makes the transform encrypt the frames after this call under `keyId`, for a key rotation; the frame being
    /// encrypted, if any, keeps its key.
    ///
    /// @param keyId the key identifier, unsigned
    /// @throws IllegalStateException if the transform decrypts
    public void setKeyId(long keyId) {
        checkEncrypting();
        this.keyId = keyId;
    }

    /// {@inheritDoc}
    ///
    /// @implNote This implementation declares the context's longest header when it encrypts, and no room when it
    /// decrypts, which only shrinks the bytes.
    @Override
    public int headroom() {
        return headroom;
    }

    /// {@inheritDoc}
    ///
    /// @implNote This implementation declares the suite's tag when it encrypts, and no room when it decrypts.
    @Override
    public int tailroom() {
        return tailroom;
    }

    @Override
    public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
        return encrypting ? context.encrypt(keyId, buffer, offset, length) : context.decrypt(buffer, offset, length);
    }

    /// Throws unless the transform encrypts.
    private void checkEncrypting() {
        if (!encrypting) {
            throw new IllegalStateException("a decrypting transform has no key identifier");
        }
    }

    @Override
    public String toString() {
        return encrypting ? "SFrameTransform[encrypting, keyId=" + Long.toUnsignedString(keyId) + "]"
                : "SFrameTransform[decrypting]";
    }
}
