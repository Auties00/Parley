package com.github.auties00.parley.stacks;

import org.junit.jupiter.api.DisplayName;

/// The data channel scenarios of [PeerStackInterop] against aiortc, whose ICE (aioice), DTLS (pyOpenSSL) and SCTP
/// are each an implementation of its own. aiortc reports its ICE role but not its selected pair.
@DisplayName("aiortc interop")
class AiortcInteropTest extends PeerStackInterop {
    @Override
    Stack stack() {
        return Stack.AIORTC;
    }

    @Override
    boolean reportsIceRole() {
        return true;
    }

    @Override
    boolean reportsSelectedPair() {
        return false;
    }
}
