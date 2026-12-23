/// Provides the diagnostic context Parley's logs and JFR events carry, for code of the application's own that runs
/// inside a stack and wants its messages and events to carry it too.
///
/// [LogContext] names the peer connection, transport, component, media section and synchronization source a thread
/// works for; every Parley component captures it when it is created and binds it on the threads it starts.
/// [ContextLogger] puts it in front of every message logged through it, and [ContextEvent] is the base of the JFR
/// events that record it. The module documentation lists the events Parley commits.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.diagnostics;
