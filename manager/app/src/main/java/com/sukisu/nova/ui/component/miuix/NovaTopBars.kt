package com.sukisu.nova.ui.component.miuix

import androidx.compose.foundation.layout.RowScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.sukisu.nova.ui.component.bottombar.LocalRailCenterObstructionStart
import com.sukisu.nova.ui.theme.LocalTopBarBandProgress
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.SmallTopAppBar as MiuixSmallTopAppBar
import top.yukonga.miuix.kmp.basic.TopAppBar as MiuixTopAppBar
import top.yukonga.miuix.kmp.basic.TopAppBarDefaults
import top.yukonga.miuix.kmp.theme.MiuixTheme

/**
 * Replacement for Miuix [MiuixTopAppBar] that keeps the nested-scroll and blur plumbing in one
 * place.
 *
 * The bar itself stays the stock Miuix large title bar: the pages own the surface colour (they go
 * transparent when a blur band or a wallpaper is behind the bar), so nothing here needs to know
 * how the page is painted. Two things are added on top of the library bar:
 *
 * - the collapse progress is published to [LocalTopBarBandProgress], so the page's `BlurredBar`
 *   frost fades in while content scrolls under the bar and fades out again at the top, even when
 *   the page does not hand its scroll behavior to `BlurredBar`;
 * - the collapsed navigation rail reports where its pill ends, so a centred title narrows instead
 *   of sliding underneath it.
 */
@Composable
fun TopAppBar(
    title: String,
    modifier: Modifier = Modifier,
    color: Color = MiuixTheme.colorScheme.surface,
    titleColor: Color = MiuixTheme.colorScheme.onSurface,
    largeTitle: String = title,
    largeTitleColor: Color = MiuixTheme.colorScheme.onSurface,
    subtitle: String = "",
    subtitleColor: Color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
    navigationIcon: @Composable () -> Unit = {},
    actions: @Composable RowScope.() -> Unit = {},
    scrollBehavior: ScrollBehavior? = null,
    defaultWindowInsetsPadding: Boolean = true,
    titlePadding: Dp = TopAppBarDefaults.TitlePadding,
    navigationIconPadding: Dp = TopAppBarDefaults.NavigationIconPadding,
    actionIconPadding: Dp = TopAppBarDefaults.ActionIconPadding,
    bottomContent: @Composable () -> Unit = {},
) {
    val bandProgress = LocalTopBarBandProgress.current
    val bandState = scrollBehavior?.state
    if (bandState != null) {
        LaunchedEffect(bandState) {
            snapshotFlow { bandState.collapsedFraction.coerceIn(0f, 1f) }
                .collect { bandProgress.fraction = it }
        }
    }
    MiuixTopAppBar(
        title = title,
        modifier = modifier,
        color = color,
        titleColor = titleColor,
        largeTitle = largeTitle,
        largeTitleColor = largeTitleColor,
        subtitle = subtitle,
        subtitleColor = subtitleColor,
        navigationIcon = navigationIcon,
        actions = actions,
        scrollBehavior = scrollBehavior,
        // While the navigation rail is collapsed, its pill sits over the page edge and would start
        // covering a centred title; the rail publishes where it ends so the bar can narrow the
        // title instead of letting it slide underneath.
        centerObstructionStart = LocalRailCenterObstructionStart.current(),
        defaultWindowInsetsPadding = defaultWindowInsetsPadding,
        titlePadding = titlePadding,
        navigationIconPadding = navigationIconPadding,
        actionIconPadding = actionIconPadding,
        bottomContent = bottomContent,
    )
}

/**
 * Replacement for Miuix [MiuixSmallTopAppBar]; only forwards, adding the collapsed-rail
 * obstruction so pinned titles behave like the large bars.
 */
@Composable
fun SmallTopAppBar(
    title: String,
    modifier: Modifier = Modifier,
    color: Color = MiuixTheme.colorScheme.surface,
    titleColor: Color = MiuixTheme.colorScheme.onSurface,
    subtitle: String = "",
    subtitleColor: Color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
    navigationIcon: @Composable () -> Unit = {},
    actions: @Composable RowScope.() -> Unit = {},
    scrollBehavior: ScrollBehavior? = null,
    defaultWindowInsetsPadding: Boolean = true,
    titlePadding: Dp = TopAppBarDefaults.TitlePadding,
    navigationIconPadding: Dp = TopAppBarDefaults.NavigationIconPadding,
    actionIconPadding: Dp = TopAppBarDefaults.ActionIconPadding,
    bottomContent: @Composable () -> Unit = {},
) {
    MiuixSmallTopAppBar(
        title = title,
        modifier = modifier,
        color = color,
        titleColor = titleColor,
        subtitle = subtitle,
        subtitleColor = subtitleColor,
        navigationIcon = navigationIcon,
        actions = actions,
        scrollBehavior = scrollBehavior,
        centerObstructionStart = LocalRailCenterObstructionStart.current(),
        defaultWindowInsetsPadding = defaultWindowInsetsPadding,
        titlePadding = titlePadding,
        navigationIconPadding = navigationIconPadding,
        actionIconPadding = actionIconPadding,
        bottomContent = bottomContent,
    )
}
