package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;

/// The interop scenarios against headless Chrome (Chrome for Testing in CI), run only when the system property
/// `parley.chrome` or the environment variable `PARLEY_CHROME` names its executable.
@Tag("chrome")
@DisplayName("Chrome interop")
class ChromeInteropTest extends BrowserInterop {
    @Override
    Browser browser() {
        return new Browser.Chrome();
    }
}
