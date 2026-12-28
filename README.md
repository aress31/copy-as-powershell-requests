# Copy as PowerShell Requests

[![CI](https://github.com/aress31/copy-as-powershell-requests/actions/workflows/ci.yml/badge.svg)](https://github.com/aress31/copy-as-powershell-requests/actions/workflows/ci.yml)
[![BApp Store](https://img.shields.io/badge/BApp_Store-orange)](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe)
[![Burp Suite 2026.7+](https://img.shields.io/badge/Burp_Suite-2026.7%2B-f63)](#installation)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#build-from-source)
[![Apache License 2.0](https://img.shields.io/badge/License-Apache_2.0-green)](LICENSE)

**Turn HTTP requests from Burp Suite into editable PowerShell scripts.**

Select one request or a batch. The extension copies a separate [`Invoke-WebRequest`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest) command for each request, with variables for the URL, method, headers, cookies and body. It writes the script to your clipboard without running it.

## Installation

Version **2.0** requires **Burp Suite 2026.7 or later** (Community Edition or Professional, build 51091 or newer).

In **Extensions → BApp Store**, search for [Copy as PowerShell Requests](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe). If version 2.0 is available, click **Install**. If the store still lists 1.x, [build 2.0 from source](#build-from-source) to use the keyboard shortcut.

## Copy requests

1. Select one or more rows in **Proxy → HTTP history**, or open a request in an HTTP message editor such as Repeater.
2. Press <kbd>Ctrl</kbd>+<kbd>P</kbd> on Windows or Linux, or <kbd>Cmd</kbd>+<kbd>P</kbd> on macOS.
3. Paste the script into a text editor to review the commands and edit the variables.

To choose a format, right-click the selection and open **Extensions → Copy as PowerShell Requests**.

| Menu action | Best for |
| --- | --- |
| **Copy as PowerShell request(s)** | Reading or editing text bodies. The keyboard shortcut uses this format. |
| **Copy as PowerShell request(s) (base64-encoded body)** | File uploads and other binary data. The script decodes the Base64 body back into bytes. |

> [!IMPORTANT]
> Review the script before running or sharing it. It can contain session cookies, authorization headers and private data. Anyone can decode a Base64 body.

To change the shortcut, open **Settings → User interface → Hotkeys** and search for **Copy as PowerShell request(s)**.

<details>
<summary>Example output for a GET request</summary>

For a request to `https://example.invalid/status` with a single `Host` header, the extension copies the following script.

```powershell
$method = [Microsoft.PowerShell.Commands.WebRequestMethod]::"GET"
$URI = [System.Uri]::new("https://example.invalid/status")
$maximumRedirection = [System.Int32] 0
$headers = [System.Collections.Generic.Dictionary[string,string]]::new()
$headers.Add("Host", "example.invalid")
$response = (Invoke-WebRequest -Method $method -Uri $URI -MaximumRedirection $maximumRedirection -Headers $headers)
$response
```

</details>

## Build from source

Install JDK 21 or 25 and clone this repository. Run the Gradle wrapper from the repository root.

| Platform | Command |
| --- | --- |
| Windows PowerShell | `.\gradlew.bat shadowJar` |
| macOS or Linux | `./gradlew shadowJar` |

In Burp, open **Extensions → Installed → Add extension**, choose **Java**, select `build/libs/copy-as-powershell-requests-all.jar` and click **Load**.

<details>
<summary>Project structure</summary>

The extension uses Kotlin, the Montoya API and FlatLaf. Burp provides Montoya at runtime.

| Source | Responsibility |
| --- | --- |
| [CopyAsPowerShellExtension.kt](src/main/kotlin/burp/CopyAsPowerShellExtension.kt) | Register and unload Burp handlers. |
| [ExtensionInfo.kt](src/main/kotlin/copyaspowershell/ExtensionInfo.kt) | Define the extension version and check Burp compatibility. |
| [CopyAsPowerShellAction.kt](src/main/kotlin/copyaspowershell/ui/CopyAsPowerShellAction.kt) | Handle menu and keyboard selections. |
| [RequestCopier.kt](src/main/kotlin/copyaspowershell/RequestCopier.kt) | Read Montoya requests, report skipped items and update the clipboard. |
| [PowerShellRequest.kt](src/main/kotlin/copyaspowershell/PowerShellRequest.kt) | Format each request independently of Burp and Swing. |

</details>

## Support

[Report a bug](https://github.com/aress31/copy-as-powershell-requests/issues/new?template=bug_report.yml) · [Request a feature](https://github.com/aress31/copy-as-powershell-requests/issues/new?template=feature_request.yml) · [Sponsor development](https://github.com/sponsors/aress31)

---

Developed by Alexandre Teyar at <img src=".github/images/aegis-cyber-icon.svg" alt="" width="16" height="16" align="absmiddle"> [Aegis Cyber](https://www.aegiscyber.co.uk/).

Inspired by PortSwigger’s [Copy as curl command](https://portswigger.net/burp/releases/professional-1-5-17).

[Apache License 2.0](LICENSE) · [Attribution](NOTICE) · [Rate on the BApp Store](https://portswigger.net/bappstore/4da25d602db04f5ca7c4b668e4611cfe)
