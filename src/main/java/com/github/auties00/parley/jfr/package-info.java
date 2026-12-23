/// Provides [Diagnostics], the facade through which Parley commits its `parley.*` JFR events, at no cost while no
/// recording enables them, and the event types themselves.
///
/// The package is internal to Parley and the module does not export it; the module documentation lists the events,
/// and an application records its own as subclasses of
/// [ContextEvent][com.github.auties00.parley.diagnostics.ContextEvent].
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
package com.github.auties00.parley.jfr;
