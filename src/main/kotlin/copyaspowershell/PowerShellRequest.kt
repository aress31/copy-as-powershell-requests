package copyaspowershell

private val supportedMethods = setOf("DEFAULT", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "OPTIONS", "MERGE", "PATCH")

internal class PowerShellRequest(
    private val method: String,
    private val url: String,
    private val headers: Map<String, String>,
    private val contentType: String?,
    private val userAgent: String?,
    private val cookies: List<Pair<String, String>>,
    private val body: ByteArray,
) {
    val isMethodSupported = method.uppercase() in supportedMethods

    fun appendTo(
        output: StringBuilder,
        encoding: BodyEncoding,
    ) {
        with(output) {
            line($$"$method = $${method.toPowerShellLiteral()}")
            line($$"$URI = [System.Uri]::new($${url.toPowerShellLiteral()})")
            appendHeaders()
            appendCookies()
            appendBody(encoding)
            appendInvocation()
        }
    }

    private fun StringBuilder.appendHeaders() {
        line($$"$headers = @{}")
        for ((name, value) in headers) {
            line($$"$headers[$${name.toPowerShellLiteral()}] = $${value.toPowerShellLiteral()}")
        }
        contentType?.let { line($$"$contentType = $${it.toPowerShellLiteral()}") }
        userAgent?.let { line($$"$userAgent = $${it.toPowerShellLiteral()}") }
    }

    private fun StringBuilder.appendCookies() {
        if (cookies.isEmpty()) return
        // New-Object also loads the web cmdlet types in a fresh PowerShell session.
        line($$"$webSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession")
        for ((name, value) in cookies) {
            val cookie = "[System.Net.Cookie]::new(${name.toPowerShellLiteral()}, ${value.toPowerShellLiteral()})"
            line($$"$webSession.Cookies.Add($URI, $$cookie)")
        }
    }

    private fun StringBuilder.appendBody(encoding: BodyEncoding) {
        if (body.isEmpty()) return
        append($$"$body = ")
        appendBodyLiteral(body, encoding)
        append(System.lineSeparator())
    }

    private fun StringBuilder.appendInvocation() {
        // Windows PowerShell 5.1 can run page scripts during full HTML parsing.
        append($$"$response = Invoke-WebRequest -UseBasicParsing -Method $method -Uri $URI")
        append($$" -MaximumRedirection 0 -Headers $headers")
        if (contentType != null) append($$" -ContentType $contentType")
        if (userAgent != null) append($$" -UserAgent $userAgent")
        if (cookies.isNotEmpty()) append($$" -WebSession $webSession")
        if (body.isNotEmpty()) append($$" -Body $body")
        append(System.lineSeparator())
        append($$"$response")
    }
}

private fun StringBuilder.line(value: String) {
    append(value).append(System.lineSeparator())
}
