package copyaspowershell

import kotlin.io.encoding.Base64

internal enum class BodyEncoding {
    STANDARD,
    BASE64,
}

// Route all request data through these encoders to prevent PowerShell interpolation.
// PowerShell recognizes smart quotes as delimiters, so only printable ASCII is quoted directly.
private val printableAscii = ' '.code..'~'.code

internal fun String.toPowerShellLiteral(): String =
    if (all { it.code in printableAscii }) {
        singleQuoted()
    } else {
        buildString {
            append("[System.Text.Encoding]::UTF8.GetString(")
            appendByteArrayLiteral(this@toPowerShellLiteral.encodeToByteArray())
            append(')')
        }
    }

internal fun StringBuilder.appendBodyLiteral(
    body: ByteArray,
    encoding: BodyEncoding,
) {
    if (encoding == BodyEncoding.STANDARD && body.all { it.toInt() in printableAscii }) {
        append(body.decodeToString().singleQuoted())
    } else {
        appendByteArrayLiteral(body)
    }
}

private fun String.singleQuoted(): String = "'${replace("'", "''")}'"

private fun StringBuilder.appendByteArrayLiteral(bytes: ByteArray) {
    append("[System.Convert]::FromBase64String('")
    Base64.encodeToAppendable(bytes, this)
    append("')")
}
