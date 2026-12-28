package copyaspowershell.ui

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse
import burp.api.montoya.ui.hotkey.HotKey
import burp.api.montoya.ui.hotkey.HotKeyEvent
import burp.api.montoya.ui.hotkey.HotKeyHandler
import com.formdev.flatlaf.util.SystemInfo
import copyaspowershell.BodyEncoding
import java.awt.Component
import java.util.Optional
import javax.swing.Icon
import javax.swing.JMenuItem
import kotlin.jvm.optionals.getOrNull

private const val SHORTCUT = "Shift+C"

internal class CopyAsPowerShellAction(
    private val copy: (List<HttpRequestResponse>, BodyEncoding) -> Unit,
) : ContextMenuItemsProvider,
    HotKey,
    HotKeyHandler {
    override fun name() = "Copy as PowerShell request(s)"

    override fun hotkey() = if (SystemInfo.isMacOS) "Cmd+$SHORTCUT" else "Ctrl+$SHORTCUT"

    override fun handle(event: HotKeyEvent) {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isNotEmpty()) copy(messages, BodyEncoding.STANDARD)
    }

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isEmpty()) return emptyList()

        // Burp owns the active binding, which can differ from the default or be unassigned.
        fun item(
            label: String,
            icon: Icon,
            encoding: BodyEncoding,
        ) = JMenuItem(label, icon).apply {
            addActionListener { copy(messages, encoding) }
        }

        return listOf(
            item(name(), MenuIcons.terminal, BodyEncoding.STANDARD),
            item("${name()} (base64-encoded body)", MenuIcons.code, BodyEncoding.BASE64),
        )
    }

    private fun Optional<MessageEditorHttpRequestResponse>.asSelection() = listOfNotNull(getOrNull()?.requestResponse())
}
