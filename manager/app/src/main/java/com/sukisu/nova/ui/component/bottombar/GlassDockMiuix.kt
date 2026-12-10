package com.sukisu.nova.ui.component.bottombar

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CornerSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.changedToUp
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import top.yukonga.miuix.kmp.basic.BadgedBox
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.blur.Backdrop
import top.yukonga.miuix.kmp.glass.GlassMotion
import top.yukonga.miuix.kmp.glass.GlassNavigationBarDefaults
import top.yukonga.miuix.kmp.glass.glassPanel
import top.yukonga.miuix.kmp.material.GlassDefaults
import top.yukonga.miuix.kmp.material.GlassShape
import top.yukonga.miuix.kmp.material.GlassShadows
import top.yukonga.miuix.kmp.material.isRuntimeShaderSupported
import top.yukonga.miuix.kmp.theme.MiuixTheme
import kotlin.math.roundToInt

/**
 * One destination of a [GlassDockMiuix].
 *
 * [iconPath] is the appearance setting's custom image; when it points at a real file the dock
 * draws that image instead of [icon], so the bar keeps following the custom icon setting while
 * still using the glass capsule Miuix paints for its own navigation bar.
 */
@Immutable
data class GlassDockItem(
    val icon: ImageVector,
    val iconPath: String?,
    val label: String,
    val contentDescription: String? = null,
    val badge: (@Composable () -> Unit)? = null,
)

/**
 * The floating Miuix navigation bar: a glass capsule with a sliding indicator, laid out like
 * `GlassNavigationBar` but drawing [BottomBarIconContent] so custom icons work.
 *
 * [backdrop] is the page capture supplied by the caller; it is expected to already have the
 * wallpaper sources stacked underneath (see `rememberBackdropWithAppBackground`), which is what
 * keeps the glass correct over a custom background and over a dynamic wallpaper. Passing `null`
 * drops the sampling and fills the capsule with the surface container colour, exactly like the
 * library bar does.
 *
 * The bar fills the width it is given and only owns the bottom inset; the caller keeps the
 * horizontal margin and the maximum width, so the dock and the page share one geometry.
 */
@Composable
fun GlassDockMiuix(
    items: List<GlassDockItem>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    backdrop: Backdrop?,
    modifier: Modifier = Modifier,
) {
    if (items.isEmpty()) return
    val index = selectedIndex.coerceIn(0, items.lastIndex)
    val density = LocalDensity.current
    val layoutDirection = LocalLayoutDirection.current
    val surfaceContainer = MiuixTheme.colorScheme.surfaceContainer
    val selectedColor = MiuixTheme.colorScheme.primary
    val unselectedColor = MiuixTheme.colorScheme.onBackground
    val shape = remember {
        GlassShape(CornerSize(50), CornerSize(50), CornerSize(50), CornerSize(50))
    }
    val capsule = remember { RoundedCornerShape(percent = 50) }
    val height = GlassNavigationBarDefaults.Height

    val contentInset = with(density) { GlassNavigationBarDefaults.ContentPaddingHorizontal.toPx() }
    val overhang = with(density) { GlassNavigationBarDefaults.IndicatorOverhang.toPx() }

    var barWidthPx by remember { mutableIntStateOf(0) }
    var pressedIndex by remember { mutableIntStateOf(-1) }
    val left = remember { Animatable(0f) }
    val right = remember { Animatable(0f) }

    val slotWidth = if (barWidthPx > 0) {
        ((barWidthPx - contentInset * 2f) / items.size).coerceAtLeast(0f)
    } else {
        0f
    }

    LaunchedEffect(index, slotWidth, overhang) {
        if (slotWidth <= 0f) return@LaunchedEffect
        val targetLeft = contentInset - overhang + index * slotWidth
        val targetRight = contentInset + overhang + (index + 1) * slotWidth
        if (right.value <= left.value) {
            left.snapTo(targetLeft)
            right.snapTo(targetRight)
        } else {
            launch { left.animateTo(targetLeft, spring(dampingRatio = 0.85f, stiffness = 700f)) }
            launch { right.animateTo(targetRight, spring(dampingRatio = 0.85f, stiffness = 700f)) }
        }
    }

    val onSelectState by rememberUpdatedState(onSelect)
    // The dock lives on the bottom edge, so it owns the navigation bar inset itself; the caller
    // only places it horizontally.
    val indicatorRest = GlassNavigationBarDefaults.indicatorColor()
    val indicatorPressed = GlassNavigationBarDefaults.indicatorPressedColor()
    val indicatorFill by animateColorAsState(
        targetValue = if (pressedIndex >= 0) indicatorPressed else indicatorRest,
        animationSpec = GlassMotion.navContent(),
        label = "dockIndicator",
    )
    val bottomInset = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val bottomPadding = if (bottomInset != 0.dp) 8.dp + bottomInset else 28.dp

    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(bottom = bottomPadding)
            .heightIn(min = height)
            .glassPanel(
                backdrop = backdrop,
                shape = shape,
                style = GlassDefaults.Style,
                material = GlassNavigationBarDefaults.material(),
                stroke = GlassNavigationBarDefaults.stroke(),
                shadow = GlassShadows.Float,
                shading = false,
                fallback = if (backdrop == null || !isRuntimeShaderSupported()) {
                    Modifier
                        .clip(shape)
                        .background(surfaceContainer)
                } else {
                    null
                },
            )
            .onSizeChanged { barWidthPx = it.width }
            .pointerInput(items.size, contentInset, slotWidth, layoutDirection) {
                if (slotWidth <= 0f) return@pointerInput
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)

                    fun indexAt(x: Float): Int {
                        val logical = if (layoutDirection == LayoutDirection.Rtl) size.width - x else x
                        return ((logical - contentInset) / slotWidth)
                            .toInt()
                            .coerceIn(0, items.lastIndex)
                    }

                    var current = indexAt(down.position.x)
                    pressedIndex = current
                    try {
                        while (true) {
                            val event = awaitPointerEvent()
                            val change = event.changes.firstOrNull { it.id == down.id } ?: break
                            if (change.isConsumed) break
                            if (!change.pressed) {
                                if (change.changedToUp()) {
                                    change.consume()
                                    onSelectState(current)
                                }
                                break
                            }
                            val next = indexAt(change.position.x)
                            if (next != current) {
                                current = next
                                pressedIndex = next
                            }
                            change.consume()
                        }
                    } finally {
                        pressedIndex = -1
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        // The indicator is measured per frame from the two animated edges, so the capsule slides
        // and is never drawn outside the bar.
        Box(
            modifier = Modifier
                .padding(vertical = GlassNavigationBarDefaults.IndicatorPaddingVertical)
                .layout { measurable, constraints ->
                    val start = left.value.roundToInt().coerceIn(0, constraints.maxWidth)
                    val end = right.value.roundToInt().coerceIn(start, constraints.maxWidth)
                    val placeable = measurable.measure(
                        constraints.copy(
                            minWidth = end - start,
                            maxWidth = end - start,
                        ),
                    )
                    layout(constraints.maxWidth, placeable.height) {
                        placeable.placeRelative(IntOffset(start, 0))
                    }
                }
                .clip(capsule)
                .background(indicatorFill),
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .selectableGroup()
                .padding(horizontal = GlassNavigationBarDefaults.ContentPaddingHorizontal),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            items.forEachIndexed { position, item ->
                val selected = position == index
                val tint by animateColorAsState(
                    targetValue = if (selected) selectedColor else unselectedColor,
                    animationSpec = GlassMotion.navContent(),
                    label = "dockTint",
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = height)
                        .selectable(
                            selected = selected,
                            role = Role.Tab,
                            onClick = { onSelectState(position) },
                        )
                        .padding(
                            horizontal = GlassNavigationBarDefaults.IndicatorOverhang,
                            vertical = GlassNavigationBarDefaults.ContentPaddingVertical,
                        ),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(
                        GlassNavigationBarDefaults.LabelSpacing,
                    ),
                ) {
                    val icon: @Composable () -> Unit = {
                        BottomBarIconContent(
                            icon = item.icon,
                            iconPath = item.iconPath,
                            contentDescription = null,
                            tint = tint,
                            size = GlassNavigationBarDefaults.IconSize,
                        )
                    }
                    if (item.badge != null) {
                        BadgedBox(badge = { item.badge.invoke() }) { icon() }
                    } else {
                        icon()
                    }
                    Text(
                        text = item.label,
                        color = tint,
                        fontSize = with(density) { GlassNavigationBarDefaults.LabelSize.toSp() },
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
