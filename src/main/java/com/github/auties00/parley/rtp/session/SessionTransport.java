package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.transport.RtpTransport;

import java.io.IOException;
import java.nio.ByteBuffer;

/// The part of an [RtpTransport] a session uses, so tests can drive a session over an in-memory transport.
interface SessionTransport {
    void sendRtp(ByteBuffer plainRtp) throws IOException;

    /// Sends a packet the caller keeps, leaving its bytes untouched; by default through a read-only view, which a
    /// transport protects from a copy.
    default void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
        sendRtp(plainRtp.asReadOnlyBuffer());
    }

    void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException;

    void setRtpReceiver(PacketReceiver receiver);

    void setRtcpReceiver(PacketReceiver receiver);

    int protectionOverhead();

    /// Retires a local SSRC for good; see [RtpTransport#retireSendSource(long)]. By default it does nothing, as a
    /// transport without protection state has nothing to release.
    default void retireSendSource(long ssrc) {
    }

    static SessionTransport of(RtpTransport transport) {
        return new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) throws IOException {
                transport.sendRtp(plainRtp);
            }

            @Override
            public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
                transport.sendRetainedRtp(plainRtp);
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
                transport.sendRtcp(plainCompoundRtcp);
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
                transport.setRtpReceiver(receiver);
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
                transport.setRtcpReceiver(receiver);
            }

            @Override
            public int protectionOverhead() {
                return transport.protectionOverhead();
            }

            @Override
            public void retireSendSource(long ssrc) {
                transport.retireSendSource(ssrc);
            }
        };
    }
}
