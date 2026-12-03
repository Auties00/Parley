package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;

/// The interop scenarios against headless Firefox, run only when the system property `parley.firefox` or the
/// environment variable `PARLEY_FIREFOX` names its executable.
@Tag("firefox")
@DisplayName("Firefox interop")
class FirefoxInteropTest extends BrowserInterop {
    @Override
    Browser browser() {
        return new Browser.Firefox();
    }
}
