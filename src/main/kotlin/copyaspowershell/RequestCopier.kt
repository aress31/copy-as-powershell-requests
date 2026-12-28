package copyaspowershell

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.requests.MalformedRequestException
import burp.api.montoya.logging.Logging
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection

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
        val script =
            buildString {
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
                    request.appendTo(this, encoding)
                    append(System.lineSeparator()).append(System.lineSeparator())
                }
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
            writeClipboard(script)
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
        headers = headers().map { it.name() to it.value() },
        cookies = parameters(HttpParameterType.COOKIE).map { it.name() to it.value() },
        body = body().bytes,
    )

private fun writeSystemClipboard(script: String) {
    Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(script), null)
}
