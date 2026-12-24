package fr.pepouz.design

import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp

private val light = lightColorScheme(
    primary = Color(0xFF174D37),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD6F5C4),
    onPrimaryContainer = Color(0xFF173B2A),
    background = Color(0xFFF7F9F2),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF172B22),
    onSurfaceVariant = Color(0xFF49584E),
    outline = Color(0xFF617367),
    error = Color(0xFFB3261E),
    onError = Color(0xFFFFFFFF)
)

private val dark = darkColorScheme(
    primary = Color(0xFFD6F5C4),
    onPrimary = Color(0xFF173B2A),
    primaryContainer = Color(0xFF245B43),
    onPrimaryContainer = Color(0xFFD6F5C4),
    background = Color(0xFF101C15),
    surface = Color(0xFF19291F),
    onSurface = Color(0xFFE6F1E5),
    onSurfaceVariant = Color(0xFFBBCABB),
    outline = Color(0xFF86988A),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005)
)

@Composable
fun PepouzTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (darkTheme) dark else light, shapes = Shapes(small = RoundedCornerShape(8.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(24.dp)), content = content)
}
