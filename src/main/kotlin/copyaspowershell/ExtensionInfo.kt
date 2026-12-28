package copyaspowershell

import burp.api.montoya.core.Version

internal const val EXTENSION_NAME = "Copy as PowerShell Requests"
internal const val EXTENSION_VERSION = "2.0"

// Match the Montoya release and the Implementation-Version in its Burp desktop JAR.
private const val MINIMUM_BURP_VERSION = "2026.7"
private const val MINIMUM_BURP_BUILD = 51_091L

internal fun checkBurpVersion(version: Version) {
    val build = version.buildNumber()
    check(build >= MINIMUM_BURP_BUILD) {
        "$EXTENSION_NAME requires Burp Suite $MINIMUM_BURP_VERSION or later (build $MINIMUM_BURP_BUILD or higher). " +
            "Found $version (build $build)."
    }
}
