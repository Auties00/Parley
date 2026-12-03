package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;

/// The interop scenarios against Safari on macOS, driven through `safaridriver` (enabled once with
/// `sudo safaridriver --enable`), run only when the system property `parley.safari` or the environment variable
/// `PARLEY_SAFARI` names the `safaridriver` executable. Safari has no fake devices, so the page generates its media,
/// and it cannot be restricted to one DTLS version, so the DTLS 1.3 cases skip.
@Tag("safari")
@DisplayName("Safari interop")
class SafariInteropTest extends BrowserInterop {
    @Override
    Browser browser() {
        return new Browser.Safari();
    }
}
