package burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Registration
import burp.api.montoya.ui.UserInterface
import copyaspowershell.EXTENSION_NAME
import copyaspowershell.EXTENSION_VERSION
import copyaspowershell.RequestCopier
import copyaspowershell.checkBurpVersion
import copyaspowershell.ui.CopyAsPowerShellAction

class CopyAsPowerShellExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        val extension = api.extension()
        extension.setName(EXTENSION_NAME)
        val logging = api.logging()
        val registrations = ArrayDeque<Registration>()

        fun registerCopyAction(
            ui: UserInterface,
            action: CopyAsPowerShellAction,
        ) {
            registrations += ui.registerContextMenuItemsProvider(action)
            try {
                registrations += ui.registerHotKeyHandler(action, action)
            } catch (e: Exception) {
                logging.logToError("Could not register ${action.hotkey()}. Use the context menu instead.", e)
            }
        }

        fun unload() {
            while (registrations.isNotEmpty()) {
                val registration = registrations.removeLast()
                try {
                    if (registration.isRegistered) registration.deregister()
                } catch (e: Exception) {
                    logging.logToError("Failed to deregister a Burp component.", e)
                }
            }
        }

        try {
            checkBurpVersion(api.burpSuite().version())
            registrations += extension.registerUnloadingHandler(::unload)

            val action = CopyAsPowerShellAction(RequestCopier(logging)::copy)
            registerCopyAction(api.userInterface(), action)
            logging.logToOutput("$EXTENSION_NAME $EXTENSION_VERSION loaded.")
        } catch (failure: Throwable) {
            unload()
            logging.raiseErrorEvent(failure.message ?: "$EXTENSION_NAME could not start.")
            throw failure
        }
    }
}
