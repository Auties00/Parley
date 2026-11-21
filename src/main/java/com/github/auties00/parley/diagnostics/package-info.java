/// Provides Parley's diagnostics: the logging context every thread carries and the JFR events the components commit.
///
/// [LogContext] names the peer connection, transport, component, media section and synchronization source a thread
/// works for; [ContextLogger] puts it in front of every message Parley logs. [Diagnostics] commits the `parley.*`
/// JFR events, at no cost while no recording enables them.
///
/// The package is internal to Parley and the module does not export it; the module documentation lists the events.
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.diagnostics;
