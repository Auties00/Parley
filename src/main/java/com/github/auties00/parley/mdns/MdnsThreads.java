package com.github.auties00.parley.mdns;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;

import java.util.concurrent.ThreadFactory;

/// The threads of a responder or resolver opened through a [ParleyRuntime].
final class MdnsThreads {
    private MdnsThreads() {
    }

    /// {@return the factory of the reading threads of sockets opened through `stack`: the runtime's reader role for
    /// a system stack, which also spreads the responder's later threads over the runtime's timer role, and the
    /// stack's own factory for any other}
    ///
    /// @param stack   the stack the sockets are opened through
    /// @param runtime the runtime
    static ThreadFactory readers(NetworkStack stack, ParleyRuntime runtime) {
        var readers = runtime.readerThreads(stack);
        return readers == runtime.threads(ParleyThreadRole.READER)
                ? runtime.asSingleFactory(ParleyThreadRole.READER) : readers;
    }
}
