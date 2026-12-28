package copyaspowershell

import kotlin.io.encoding.Base64

private val supportedMethods = setOf("DEFAULT", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "OPTIONS", "MERGE", "PATCH")

internal enum class BodyEncoding {
    STANDARD,
    BASE64,
}

internal class PowerShellRequest(
    private val method: String,
    private val url: String,
    private val headers: List<Pair<String, String>>,
    private val cookies: List<Pair<String, String>>,
    private val body: ByteArray,
) {
    val isMethodSupported = method in supportedMethods

    fun appendTo(
        output: StringBuilder,
        encoding: BodyEncoding,
    ) {
        with(output) {
            line($$"$method = [Microsoft.PowerShell.Commands.WebRequestMethod]::$${method.quoted()}")
            line($$"$URI = [System.Uri]::new($${url.quoted()})")
            line($$"$maximumRedirection = [System.Int32] 0")
            appendHeaders()
            appendCookies()
            val bodyVariable = appendBody(encoding)
            appendInvocation(bodyVariable)
        }
    }

    private fun StringBuilder.appendHeaders() {
        line($$"$headers = [System.Collections.Generic.Dictionary[string,string]]::new()")
        for ((name, value) in headers) {
            when (name.lowercase()) {
                "connection", "content-length", "cookie" -> continue
                "content-type" -> line($$"$contentType = [System.String]::new($${value.quoted()})")
                "user-agent" -> line($$"$userAgent = [System.String]::new($${value.quoted()})")
                else -> line($$"$headers.Add($${name.quoted()}, $${value.quoted()})")
            }
        }
    }

    private fun StringBuilder.appendCookies() {
        if (cookies.isEmpty()) return
        line($$"$webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()")
        for ((name, value) in cookies) {
            val cookie = "[System.Net.Cookie]::new(${name.quoted()}, ${value.quoted()})"
            line($$"$webSession.Cookies.Add($URI, $$cookie)")
        }
    }

    private fun StringBuilder.appendBody(encoding: BodyEncoding): String? {
        if (body.isEmpty()) return null
        return when (encoding) {
            BodyEncoding.STANDARD -> {
                line($$"$body = [System.String]::new($${body.toString(Charsets.ISO_8859_1).quoted()})")
                $$"$body"
            }

            BodyEncoding.BASE64 -> {
                append($$"$body64 = [System.String]::new(\"")
                Base64.encodeToAppendable(body, this)
                line("\")")
                line($$"$bytes = [System.Convert]::FromBase64String($body64)")
                $$"$bytes"
            }
        }
    }

    private fun StringBuilder.appendInvocation(bodyVariable: String?) {
        append($$"$response = (Invoke-WebRequest -Method $method -Uri $URI")
        append($$" -MaximumRedirection $maximumRedirection -Headers $headers")
        if (headers.any { it.first.equals("content-type", ignoreCase = true) }) append($$" -ContentType $contentType")
        if (headers.any { it.first.equals("user-agent", ignoreCase = true) }) append($$" -UserAgent $userAgent")
        if (cookies.isNotEmpty()) append($$" -WebSession $webSession")
        if (bodyVariable != null) append(" -Body ").append(bodyVariable)
        line(")")
        append($$"$response")
    }
}

private fun StringBuilder.line(value: String) {
    append(value).append(System.lineSeparator())
}

private fun String.quoted(): String =
    buildString(length + 2) {
        append('"')
        for (char in this@quoted) {
            when (char) {
                '`', '#', '"', '\'', '$' -> append('`')
            }
            append(char)
        }
        append('"')
    }
