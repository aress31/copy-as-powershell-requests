package copyaspowershell.ui

import com.formdev.flatlaf.icons.FlatAbstractIcon
import org.kordamp.ikonli.feather.Feather
import org.kordamp.ikonli.swing.FontIcon
import java.awt.Component
import java.awt.Graphics2D
import javax.swing.Icon
import javax.swing.JMenuItem
import javax.swing.UIManager

internal object MenuIcons {
    val terminal = icon(Feather.TERMINAL)
    val code = icon(Feather.CODE)
}

// FlatLaf scales the glyph. Read the menu colours at paint time so theme changes apply immediately.
private fun icon(glyph: Feather): Icon =
    object : FlatAbstractIcon(16, 16, null) {
        private val fontIcon = FontIcon.of(glyph, width)

        override fun paintIcon(
            component: Component,
            graphics: Graphics2D,
        ) {
            val color =
                when {
                    !component.isEnabled -> UIManager.getColor("MenuItem.disabledForeground")
                    component is JMenuItem && component.isArmed -> UIManager.getColor("MenuItem.selectionForeground")
                    else -> null
                }
            fontIcon.iconColor = color ?: component.foreground
            fontIcon.paintIcon(component, graphics, 0, 0)
        }
    }
