package copyaspowershell.ui

import burp.api.montoya.core.Registration
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.UserInterface
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse
import burp.api.montoya.ui.hotkey.HotKey
import burp.api.montoya.ui.hotkey.HotKeyEvent
import burp.api.montoya.ui.hotkey.HotKeyHandler
import com.formdev.flatlaf.util.SystemInfo
import copyaspowershell.BodyEncoding
import java.awt.Component
import java.awt.event.InputEvent
import java.util.Optional
import javax.swing.JComponent
import javax.swing.JMenuItem
import javax.swing.KeyStroke
import javax.swing.SwingUtilities
import kotlin.jvm.optionals.getOrNull

private const val SHORTCUT_KEY = 'P'

internal class CopyAsPowerShellAction(
    private val copy: (List<HttpRequestResponse>, BodyEncoding) -> Unit,
) : ContextMenuItemsProvider,
    HotKey,
    HotKeyHandler {
    private var shortcut: KeyStroke? = null

    override fun name() = "Copy as PowerShell request(s)"

    override fun hotkey() = if (SystemInfo.isMacOS) "Cmd+$SHORTCUT_KEY" else "Ctrl+$SHORTCUT_KEY"

    fun registerShortcut(ui: UserInterface): Registration {
        val key = menuShortcut(SHORTCUT_KEY.code)
        return ui.registerHotKeyHandler(this, this).also { shortcut = key }
    }

    override fun handle(event: HotKeyEvent) {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isNotEmpty()) copy(messages, BodyEncoding.STANDARD)
    }

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isEmpty()) return emptyList()

        val standard =
            JMenuItem(name()).apply {
                shortcut?.let { key ->
                    // Display the binding in Swing. Montoya alone dispatches the keypress.
                    accelerator = key
                    SwingUtilities.getUIInputMap(this, JComponent.WHEN_IN_FOCUSED_WINDOW)?.remove(key)
                }
                addActionListener { copy(messages, BodyEncoding.STANDARD) }
            }
        val base64 =
            JMenuItem("${name()} (base64-encoded body)").apply {
                addActionListener { copy(messages, BodyEncoding.BASE64) }
            }
        return listOf(standard, base64)
    }

    private fun Optional<MessageEditorHttpRequestResponse>.asSelection() = listOfNotNull(getOrNull()?.requestResponse())
}

private fun menuShortcut(keyCode: Int): KeyStroke {
    val modifier = if (SystemInfo.isMacOS) InputEvent.META_DOWN_MASK else InputEvent.CTRL_DOWN_MASK
    return KeyStroke.getKeyStroke(keyCode, modifier)
}
