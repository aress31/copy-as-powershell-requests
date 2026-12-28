package copyaspowershell

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.requests.MalformedRequestException
import burp.api.montoya.logging.Logging
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection

private val managedHeaders = setOf("connection", "content-length", "content-type", "cookie", "user-agent")

internal class RequestCopier(
    private val logging: Logging,
    private val writeClipboard: (String) -> Unit = ::writeSystemClipboard,
) {
    fun copy(
        messages: List<HttpRequestResponse>,
        encoding: BodyEncoding,
    ) {
        var missing = 0
        var malformed = 0
        var unsupported = 0
        val script = StringBuilder()
        for (message in messages) {
            val request =
                try {
                    message.request()?.toPowerShellRequest()
                } catch (_: MalformedRequestException) {
                    malformed++
                    continue
                }
            if (request == null) {
                missing++
                continue
            }
            if (!request.isMethodSupported) unsupported++
            request.appendTo(script, encoding)
            script.append(System.lineSeparator()).append(System.lineSeparator())
        }

        val skipped = missing + malformed
        if (skipped > 0) {
            logging.logToError(
                "Skipped $skipped of ${messages.size} selected messages " +
                    "($missing with no request, $malformed with a malformed request).",
            )
        }
        if (script.isEmpty()) return

        try {
            writeClipboard(script.toString())
        } catch (_: IllegalStateException) {
            logging.raiseErrorEvent("The clipboard is busy. Try copying as PowerShell again.")
            return
        }

        if (unsupported > 0) {
            val subject = if (unsupported == 1) "One copied request uses" else "$unsupported copied requests use"
            logging.logToOutput("$subject an HTTP method that Invoke-WebRequest may not support.")
        }
    }
}

private fun HttpRequest.toPowerShellRequest() =
    PowerShellRequest(
        method = method(),
        url = url(),
        headers = requestHeaders(),
        contentType = headerValue("Content-Type"),
        userAgent = headerValue("User-Agent"),
        cookies = parameters(HttpParameterType.COOKIE).map { it.name() to it.value() },
        body = body().bytes,
    )

private fun HttpRequest.requestHeaders(): Map<String, String> {
    // Invoke-WebRequest takes a single value per header and handles some fields separately.
    val result = sortedMapOf<String, String>(String.CASE_INSENSITIVE_ORDER)
    for (header in headers()) {
        val name = header.name()
        if (name.startsWith(':') || name.lowercase() in managedHeaders) continue
        result.merge(name, header.value()) { previous, next -> "$previous, $next" }
    }
    return result
}

private fun writeSystemClipboard(script: String) {
    Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(script), null)
}
