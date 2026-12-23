/// Provides [ContextThreads], which starts the threads of Parley's layers with the
/// [LogContext][com.github.auties00.parley.diagnostics.LogContext] of the component that starts them bound.
///
/// The package is internal to Parley and the module does not export it: an application binds a context on its own
/// threads with [LogContext#bind(Runnable)][com.github.auties00.parley.diagnostics.LogContext#bind(Runnable)].
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.threads;
