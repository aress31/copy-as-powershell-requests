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
import javax.swing.Icon
import javax.swing.JComponent
import javax.swing.JMenuItem
import javax.swing.KeyStroke
import javax.swing.SwingUtilities
import kotlin.jvm.optionals.getOrNull

private const val SHORTCUT_KEY = 'C'
private val defaultShortcut =
    KeyStroke.getKeyStroke(
        SHORTCUT_KEY.code,
        InputEvent.SHIFT_DOWN_MASK or if (SystemInfo.isMacOS) InputEvent.META_DOWN_MASK else InputEvent.CTRL_DOWN_MASK,
    )

internal class CopyAsPowerShellAction(
    private val copy: (List<HttpRequestResponse>, BodyEncoding) -> Unit,
) : ContextMenuItemsProvider,
    HotKey,
    HotKeyHandler {
    @Volatile
    private var shortcutRegistration: Registration? = null

    fun registerShortcut(ui: UserInterface) = ui.registerHotKeyHandler(this, this).also { shortcutRegistration = it }

    override fun name() = "Copy as PowerShell request(s)"

    override fun hotkey() = if (SystemInfo.isMacOS) "Cmd+Shift+$SHORTCUT_KEY" else "Ctrl+Shift+$SHORTCUT_KEY"

    override fun handle(event: HotKeyEvent) {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isNotEmpty()) copy(messages, BodyEncoding.STANDARD)
    }

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        val messages = event.selectedRequestResponses().ifEmpty { event.messageEditorRequestResponse().asSelection() }
        if (messages.isEmpty()) return emptyList()

        fun item(
            label: String,
            icon: Icon,
            encoding: BodyEncoding,
        ) = JMenuItem(label, icon).apply {
            if (encoding == BodyEncoding.STANDARD && shortcutRegistration?.isRegistered == true) {
                // Swing displays the default shortcut. Burp handles the keypress.
                accelerator = defaultShortcut
                SwingUtilities.getUIInputMap(this, JComponent.WHEN_IN_FOCUSED_WINDOW)?.remove(defaultShortcut)
            }
            addActionListener { copy(messages, encoding) }
        }

        return listOf(
            item(name(), MenuIcons.terminal, BodyEncoding.STANDARD),
            item("${name()} (base64-encoded body)", MenuIcons.code, BodyEncoding.BASE64),
        )
    }

    private fun Optional<MessageEditorHttpRequestResponse>.asSelection() = listOfNotNull(getOrNull()?.requestResponse())
}
