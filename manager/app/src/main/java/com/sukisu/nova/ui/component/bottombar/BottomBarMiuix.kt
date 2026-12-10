package com.sukisu.nova.ui.component.bottombar

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.selection.selectable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Cottage
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.sukisu.nova.Natives
import com.sukisu.nova.ui.LocalMainPagerState
import com.sukisu.nova.ui.theme.LocalEnableFloatingBottomBar
import com.sukisu.nova.ui.theme.LocalEnableFloatingBottomBarBlur
import com.sukisu.nova.ui.theme.backgroundAwareColor
import com.sukisu.nova.ui.util.BlurredBar
import com.sukisu.nova.ui.util.rememberBackdropWithAppBackground
import com.sukisu.nova.ui.util.CustomTextKey
import com.sukisu.nova.ui.util.customText
import top.yukonga.miuix.kmp.basic.Badge
import top.yukonga.miuix.kmp.basic.BadgedBox
import top.yukonga.miuix.kmp.basic.NavigationBar
import top.yukonga.miuix.kmp.basic.NavigationBarDefaults
import top.yukonga.miuix.kmp.basic.NavigationBarItem
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.blur.Backdrop
import top.yukonga.miuix.kmp.blur.LayerBackdrop
import top.yukonga.miuix.kmp.blur.ProgressiveBlur
import top.yukonga.miuix.kmp.theme.MiuixTheme

@Composable
fun BottomBarMiuix(
    blurBackdrop: LayerBackdrop?,
    backdrop: Backdrop,
    navigationBadge: NavigationBadgeState,
    modifier: Modifier,
) {
    val fullFeatured = Natives.isFullFeatured()
    if (!fullFeatured) return

    val mainState = LocalMainPagerState.current
    val enableFloatingBottomBar = LocalEnableFloatingBottomBar.current
    val enableFloatingBottomBarBlur = LocalEnableFloatingBottomBarBlur.current

    val bottomBarIcons = rememberBottomBarIconPaths()
    val items = BottomBarDestination.entries.map { destination ->
        Triple(
            destination,
            customText(destination.textKey),
            bottomBarIcons[destination.key],
        )
    }
    if (!enableFloatingBottomBar) {
        // Docked bar: full width, sitting on the page edge. The floating switch is the only thing
        // that may detach it from the edge, so this branch must stay a plain navigation bar — a
        // floating capsule here would make the switch look broken.
        BlurredBar(blurBackdrop, progressiveGradient = ProgressiveBlur.Bottom) {
            NavigationBar(
                modifier = modifier,
                color = if (blurBackdrop != null) Color.Transparent else backgroundAwareColor(MiuixTheme.colorScheme.surface),
                content = {
                    items.forEachIndexed { index, (destination, label, iconPath) ->
                        val selected = mainState.selectedPage == index
                        if (iconPath.isNullOrBlank()) {
                            NavigationBarItem(
                                modifier = Modifier.weight(1f),
                                icon = destination.icon,
                                label = label,
                                selected = selected,
                                onClick = {
                                    mainState.animateToPage(index)
                                },
                                badge = navigationBadgeFor(index, navigationBadge),
                            )
                        } else {
                            MiuixCustomNavigationBarItem(
                                selected = selected,
                                onClick = { mainState.animateToPage(index) },
                                icon = destination.icon,
                                iconPath = iconPath,
                                label = label,
                                badge = navigationBadgeFor(index, navigationBadge),
                            )
                        }
                    }
                }
            )
        }
    } else {
        // The floating bar is a glass capsule, so it samples the page layer the caller records for
        // it, with the wallpaper sources stacked underneath: that is what keeps it readable and
        // correct over a custom background and over a dynamic wallpaper.
        val glassBackdrop = if (enableFloatingBottomBarBlur) {
            rememberBackdropWithAppBackground(blurBackdrop)
        } else {
            null
        }
        GlassDockMiuix(
            items = items.mapIndexed { index, (destination, label, iconPath) ->
                GlassDockItem(
                    icon = destination.icon,
                    iconPath = iconPath,
                    label = label,
                    contentDescription = label,
                    badge = navigationBadgeFor(index, navigationBadge, floating = true),
                )
            },
            selectedIndex = mainState.selectedPage,
            onSelect = { mainState.animateToPage(it) },
            backdrop = glassBackdrop,
            modifier = modifier,
        )
    }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.MiuixCustomNavigationBarItem(
    selected: Boolean,
    onClick: () -> Unit,
    icon: ImageVector,
    iconPath: String,
    label: String,
    badge: (@Composable () -> Unit)?,
) {
    val tint = MiuixTheme.colorScheme.onSurfaceContainer.copy(
        alpha = if (selected) 1f else NavigationBarDefaults.UnselectedAlpha,
    )
    val interactionSource = remember { MutableInteractionSource() }
    Column(
        modifier = Modifier
            .height(NavigationBarDefaults.ItemHeight)
            .weight(1f)
            .selectable(
                selected = selected,
                interactionSource = interactionSource,
                indication = null,
                role = Role.Tab,
                onClick = onClick,
            ),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Top,
    ) {
        Box(modifier = Modifier.padding(top = NavigationBarDefaults.IconTopPadding)) {
            if (badge != null) {
                BadgedBox(badge = { badge() }) {
                    BottomBarIconContent(
                        icon = icon,
                        iconPath = iconPath,
                        contentDescription = null,
                        tint = tint,
                        size = NavigationBarDefaults.IconSize,
                    )
                }
            } else {
                BottomBarIconContent(
                    icon = icon,
                    iconPath = iconPath,
                    contentDescription = null,
                    tint = tint,
                    size = NavigationBarDefaults.IconSize,
                )
            }
        }
        Text(
            text = label,
            color = tint,
            fontSize = NavigationBarDefaults.LabelFontSize,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            modifier = Modifier.padding(bottom = NavigationBarDefaults.BottomPadding),
        )
    }
}

enum class BottomBarDestination(
    val textKey: CustomTextKey,
    val icon: ImageVector,
    val key: String,
) {
    Home(CustomTextKey.PAGE_HOME, Icons.Rounded.Cottage, "home"),
    SuperUser(CustomTextKey.PAGE_SUPERUSER, Icons.Rounded.Security, "superuser"),
    Module(CustomTextKey.PAGE_MODULES, Icons.Rounded.Extension, "module"),
    Setting(CustomTextKey.PAGE_SETTINGS, Icons.Rounded.Settings, "setting")
}

@Composable
internal fun rememberNavigationBadge(index: Int, state: NavigationBadgeState): (@Composable () -> Unit)? {
    if (index != BottomBarDestination.SuperUser.ordinal && index != BottomBarDestination.Module.ordinal) return null
    val currentState by rememberUpdatedState(state)
    return remember(index) { { navigationBadgeFor(index, currentState)?.invoke() } }
}

internal fun navigationBadgeFor(
    index: Int,
    state: NavigationBadgeState,
    floating: Boolean = false,
): (@Composable () -> Unit)? {
    val badge = badgeFor(index, state) ?: return null
    return when (badge.tone) {
        BadgeTone.Alert -> {
            {
                Badge {
                    Text(badge.count.toString())
                }
            }
        }

        BadgeTone.Accent -> {
            {
                Badge(
                    containerColor = if (floating) MiuixTheme.colorScheme.primaryContainer else MiuixTheme.colorScheme.primary,
                    contentColor = if (floating) MiuixTheme.colorScheme.onPrimaryContainer else MiuixTheme.colorScheme.onPrimary,
                ) {
                    Text(badge.count.toString())
                }
            }
        }
    }
}
