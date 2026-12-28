# Copy as PowerShell Requests

[![CI](https://github.com/aress31/copy-as-powershell-requests/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/copy-as-powershell-requests/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe)
[![Burp Suite 2026.7+](https://img.shields.io/badge/Burp_Suite-2026.7%2B-f63)](#installation)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

Copy one or more HTTP requests from Burp Suite as a PowerShell script. Each request becomes an editable [`Invoke-WebRequest`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest) command. The extension copies the script to your clipboard without running it.

## Installation

Version **2.0** requires **Burp Suite 2026.7 or later** (Community Edition or Professional, build 51091 or newer).

In Burp, open **Extensions → BApp Store** and search for [Copy as PowerShell Requests](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe). If the listing shows 2.0 or later, click **Install**. If it shows 1.x, [build from source](#build-from-source) to get the keyboard shortcut and automatic body encoding.

## Copy requests

1. Select one or more rows in **Proxy → HTTP history**, or open a request in **Repeater**.
2. Press <kbd>Ctrl+Shift+C</kbd> on Windows or Linux, or <kbd>Cmd+Shift+C</kbd> on macOS.
3. Paste the script into a text editor to review the URL, method, headers, cookies and body of each request.

If the shortcut is already assigned, use the right-click menu or open **Settings → User interface → Hotkeys**. Double-click **Copy as PowerShell request(s)**, press an unused key combination and click **Apply**.

> [!IMPORTANT]
> Review generated scripts before running or sharing them. They may contain sensitive information, including session cookies and authorization headers. Base64 encoding does not protect this information.

### Choose a body format

Right-click the selection and open **Extensions → Copy as PowerShell Requests**.

| Menu action | What gets copied |
| --- | --- |
| **Copy as PowerShell request(s)** | The shortcut uses this format. Bodies containing only printable ASCII stay editable as text. All other bodies use Base64. |
| **Copy as PowerShell request(s) (base64-encoded body)** | Every non-empty body uses Base64. Use this for file uploads or when you need the original bytes. |

For example, the shortcut keeps single-line ASCII JSON readable and encodes multiline JSON as Base64. The script decodes Base64 bodies back into bytes before sending them.

<details>
<summary>Example output for a JSON request</summary>

```powershell
$method = 'POST'
$URI = [System.Uri]::new('https://example.invalid/notes')
$headers = @{}
$headers['Host'] = 'example.invalid'
$contentType = 'application/json'
$body = '{"title":"Draft"}'
$response = Invoke-WebRequest -UseBasicParsing -Method $method -Uri $URI -MaximumRedirection 0 -Headers $headers -ContentType $contentType -Body $body
$response
```

</details>

### Request handling

- Query parameters stay in the URL. The script disables automatic redirects.
- PowerShell manages the connection and content length. The extension joins repeated values in `$headers` with commas.
- If a request is missing or malformed, the extension skips it. In **Extensions → Installed**, select the extension and check **Errors** for skipped requests or **Output** for warnings about unsupported HTTP methods.

## Build from source

Clone the repository and run the Gradle wrapper from its root with JDK 21 or 25.

| Platform | Command |
| --- | --- |
| Windows PowerShell | `.\gradlew.bat shadowJar` |
| macOS or Linux | `./gradlew shadowJar` |

In Burp, open **Extensions → Installed**, click **+** (Add extension), select `build/libs/copy-as-powershell-requests-all.jar` and click **Load**.

<details>
<summary>Project structure</summary>

- [CopyAsPowerShellExtension](src/main/kotlin/burp/CopyAsPowerShellExtension.kt) registers and unloads the Montoya handlers. [ExtensionInfo](src/main/kotlin/copyaspowershell/ExtensionInfo.kt) checks Burp compatibility.
- [CopyAsPowerShellAction](src/main/kotlin/copyaspowershell/ui/CopyAsPowerShellAction.kt) handles menu and keyboard input. [MenuIcons](src/main/kotlin/copyaspowershell/ui/MenuIcons.kt) renders the Feather icons using the current theme.
- [RequestCopier](src/main/kotlin/copyaspowershell/RequestCopier.kt) reads selected requests and updates the clipboard.
- [PowerShellRequest](src/main/kotlin/copyaspowershell/PowerShellRequest.kt) builds each command. [PowerShellEncoding](src/main/kotlin/copyaspowershell/PowerShellEncoding.kt) quotes text and encodes bytes to keep request data separate from PowerShell code.

</details>

## Support

[Report a bug](https://github.com/aress31/copy-as-powershell-requests/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/copy-as-powershell-requests/issues/new?template=feature_request.yml) · [Sponsor development](https://github.com/sponsors/aress31)

---

Developed by Alexandre Teyar at <img src=".github/images/aegis-cyber-icon.svg" alt="" width="16" height="16" align="absmiddle"> [Aegis Cyber](https://www.aegiscyber.co.uk/).

Inspired by PortSwigger’s [Copy as curl command](https://portswigger.net/burp/releases/professional-1-5-17).

[Apache License 2.0](LICENSE) · [Attribution](NOTICE) · [Rate on the BApp Store](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe)
