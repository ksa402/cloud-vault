package com.cloudvault.app.ui

import android.app.Activity
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

// Safe-door petrol and brass. Brass means "the lock is acting": the dial, the approve button, the mark.
private val Petrol = Color(0xFF0E4A54)
private val PetrolNight = Color(0xFF0A2329)
private val Brass = Color(0xFFE0AC45)
private val BrassDeep = Color(0xFF8F5F0C)

private val DarkColors = darkColorScheme(
    primary = Brass,
    onPrimary = Color(0xFF2B1D00),
    secondary = Brass,
    onSecondary = Color(0xFF2B1D00),
    secondaryContainer = Color(0xFF24505A),
    onSecondaryContainer = Color(0xFFF3E3BF),
    background = PetrolNight,
    onBackground = Color(0xFFE7F0EF),
    surface = PetrolNight,
    onSurface = Color(0xFFE7F0EF),
    onSurfaceVariant = Color(0xFFA3BABD),
    surfaceVariant = Color(0xFF173C45),
    surfaceContainer = Color(0xFF0F2E35),
    surfaceContainerHigh = Color(0xFF14373F),
    surfaceContainerHighest = Color(0xFF173C45),
    outline = Color(0xFF4F7178),
    outlineVariant = Color(0xFF214650),
    inverseSurface = Color(0xFFE7F0EF),
    inverseOnSurface = PetrolNight,
    error = Color(0xFFFF9C8F),
    onError = Color(0xFF4A0800),
)

private val LightColors = lightColorScheme(
    primary = Petrol,
    onPrimary = Color.White,
    secondary = BrassDeep,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFCFE3E4),
    onSecondaryContainer = Color(0xFF0B3138),
    background = Color(0xFFEFF4F3),
    onBackground = Color(0xFF10282C),
    surface = Color(0xFFEFF4F3),
    onSurface = Color(0xFF10282C),
    onSurfaceVariant = Color(0xFF4C6468),
    surfaceVariant = Color(0xFFDCE7E6),
    surfaceContainer = Color(0xFFE3ECEB),
    surfaceContainerHigh = Color(0xFFFFFFFF),
    surfaceContainerHighest = Color(0xFFDCE7E6),
    outline = Color(0xFF78918F),
    outlineVariant = Color(0xFFC9D7D6),
    inverseSurface = Color(0xFF10282C),
    inverseOnSurface = Color(0xFFEFF4F3),
    error = Color(0xFFB3261E),
    onError = Color.White,
)

@Composable
fun CloudVaultTheme(darkTheme: Boolean, content: @Composable () -> Unit) {
    val view = LocalView.current
    val window = (view.context as? Activity)?.window
    if (window != null) SideEffect {
        WindowCompat.getInsetsController(window, view).run {
            isAppearanceLightStatusBars = !darkTheme
            isAppearanceLightNavigationBars = !darkTheme
        }
    }
    MaterialTheme(colorScheme = if (darkTheme) DarkColors else LightColors, content = content)
}
