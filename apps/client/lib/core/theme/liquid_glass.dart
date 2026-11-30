import 'dart:ui';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

/// SafeCode 统一设计系统（标准精致卡片模式 + 液态玻璃 Liquid Glass 模式）：
/// 统一全应用圆角 (20px)、表面层次、描边、分组卡片、导航栏与弹窗语言，消除页面间割裂感。
class LiquidGlassTheme {
  static const double cardRadius = 20;

  static Route<void> vaultPageRoute(
    BuildContext context,
    WidgetBuilder builder,
  ) {
    if (Theme.of(context).scaffoldBackgroundColor != Colors.transparent) {
      return MaterialPageRoute<void>(builder: builder);
    }
    // Glass pages share the backdrop below the Navigator. Switch the content
    // in one frame so outgoing and incoming translucent surfaces never overlap.
    return PageRouteBuilder<void>(
      transitionDuration: Duration.zero,
      reverseTransitionDuration: Duration.zero,
      allowSnapshotting: false,
      pageBuilder: (context, _, _) => builder(context),
    );
  }

  static ThemeData buildTheme({
    required Color seedColor,
    required Brightness brightness,
    required bool liquidGlass,
  }) {
    final isDark = brightness == Brightness.dark;
    final colorScheme = ColorScheme.fromSeed(
      seedColor: seedColor,
      brightness: brightness,
    );
    final base = ThemeData(
      useMaterial3: true,
      colorScheme: colorScheme,
      brightness: brightness,
    );

    final overlayStyle = isDark
        ? SystemUiOverlayStyle.light
        : SystemUiOverlayStyle.dark;

    if (!liquidGlass) {
      final canvas = isDark ? const Color(0xFF0D1017) : const Color(0xFFF3F5F9);
      final surfaceCard = isDark ? const Color(0xFF171C26) : Colors.white;
      final hairline = isDark
          ? Colors.white.withValues(alpha: 0.08)
          : Colors.black.withValues(alpha: 0.06);

      return base.copyWith(
        scaffoldBackgroundColor: canvas,
        appBarTheme: AppBarTheme(
          backgroundColor: canvas,
          surfaceTintColor: Colors.transparent,
          systemOverlayStyle: overlayStyle,
          elevation: 0,
          scrolledUnderElevation: 0,
          centerTitle: false,
          titleTextStyle: base.textTheme.titleLarge?.copyWith(
            fontWeight: FontWeight.w700,
            fontSize: 20,
            color: colorScheme.onSurface,
          ),
        ),
        cardTheme: CardThemeData(
          color: surfaceCard,
          elevation: 0,
          margin: EdgeInsets.zero,
          surfaceTintColor: Colors.transparent,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(cardRadius),
            side: BorderSide(color: hairline, width: 1),
          ),
        ),
        drawerTheme: DrawerThemeData(
          backgroundColor: canvas,
          surfaceTintColor: Colors.transparent,
        ),
        dialogTheme: DialogThemeData(
          backgroundColor: surfaceCard,
          surfaceTintColor: Colors.transparent,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(24),
          ),
        ),
        bottomSheetTheme: BottomSheetThemeData(
          backgroundColor: surfaceCard,
          surfaceTintColor: Colors.transparent,
          shape: const RoundedRectangleBorder(
            borderRadius: BorderRadius.vertical(top: Radius.circular(26)),
          ),
        ),
        navigationBarTheme: NavigationBarThemeData(
          height: 68,
          backgroundColor: surfaceCard,
          surfaceTintColor: Colors.transparent,
          elevation: 0,
          indicatorColor: seedColor.withValues(alpha: isDark ? 0.28 : 0.14),
        ),
      );
    }

    final glassFill = isDark
        ? Colors.white.withValues(alpha: 0.09)
        : Colors.white.withValues(alpha: 0.66);
    final glassStrongFill = isDark
        ? const Color(0xFF141824).withValues(alpha: 0.88)
        : Colors.white.withValues(alpha: 0.86);
    final specularBorder = Colors.white.withValues(alpha: isDark ? 0.18 : 0.82);

    return base.copyWith(
      scaffoldBackgroundColor: Colors.transparent,
      appBarTheme: AppBarTheme(
        backgroundColor: Colors.transparent,
        surfaceTintColor: Colors.transparent,
        systemOverlayStyle: overlayStyle,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: base.textTheme.titleLarge?.copyWith(
          fontWeight: FontWeight.w700,
          fontSize: 20,
          color: colorScheme.onSurface,
        ),
      ),
      cardTheme: CardThemeData(
        color: glassFill,
        elevation: 0,
        margin: EdgeInsets.zero,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(cardRadius),
          side: BorderSide(color: specularBorder, width: 1.1),
        ),
      ),
      drawerTheme: DrawerThemeData(
        backgroundColor: glassStrongFill,
        surfaceTintColor: Colors.transparent,
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: glassStrongFill,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(24),
          side: BorderSide(color: specularBorder, width: 1.1),
        ),
      ),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: glassStrongFill,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: const BorderRadius.vertical(top: Radius.circular(26)),
          side: BorderSide(color: specularBorder, width: 1.0),
        ),
      ),
      navigationBarTheme: NavigationBarThemeData(
        height: 64,
        backgroundColor: Colors.transparent,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        indicatorColor: seedColor.withValues(alpha: isDark ? 0.34 : 0.20),
      ),
    );
  }
}

/// 统一分组卡片组件（用于设置、生成器选项等，彻底消除平铺列表的割裂感）
class AppGroupedSection extends StatelessWidget {
  const AppGroupedSection({
    super.key,
    this.title,
    this.collapsible = false,
    required this.children,
  });

  final String? title;
  final bool collapsible;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final dividerColor = theme.colorScheme.outlineVariant.withValues(
      alpha: 0.35,
    );

    final rows = [
      for (var i = 0; i < children.length; i++) ...[
        children[i],
        if (i < children.length - 1)
          Divider(
            height: 1,
            thickness: 0.7,
            indent: 52,
            endIndent: 16,
            color: dividerColor,
          ),
      ],
    ];
    if (collapsible && title != null) {
      return Card(
        margin: const EdgeInsets.symmetric(horizontal: 4, vertical: 7),
        clipBehavior: Clip.antiAlias,
        child: ExpansionTile(
          key: PageStorageKey<String>('settings:$title'),
          shape: const Border(),
          collapsedShape: const Border(),
          tilePadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 6),
          title: Text(title!),
          children: rows,
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (title != null && title!.isNotEmpty)
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 12, 8, 8),
            child: Text(
              title!,
              style: theme.textTheme.labelLarge?.copyWith(
                fontWeight: FontWeight.w600,
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        Card(
          clipBehavior: Clip.antiAlias,
          child: Column(children: rows),
        ),
      ],
    );
  }
}

/// 液态玻璃流动光晕环境背景（始终保持固定 Stack 结构，切换主题绝不重挂载 Navigator）
class LiquidGlassBackdrop extends StatelessWidget {
  const LiquidGlassBackdrop({
    super.key,
    required this.enabled,
    required this.seedColor,
    required this.child,
  });

  final bool enabled;
  final Color seedColor;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final hsl = HSLColor.fromColor(seedColor);
    final orb1 = seedColor.withValues(alpha: isDark ? 0.36 : 0.28);
    final orb2 = hsl
        .withHue((hsl.hue + 48) % 360)
        .toColor()
        .withValues(alpha: isDark ? 0.28 : 0.22);
    final orb3 = hsl
        .withHue((hsl.hue + 310) % 360)
        .toColor()
        .withValues(alpha: isDark ? 0.22 : 0.18);

    return Stack(
      fit: StackFit.expand,
      children: [
        if (enabled)
          Positioned.fill(
            child: IgnorePointer(
              child: Stack(
                fit: StackFit.expand,
                children: [
                  DecoratedBox(
                    decoration: BoxDecoration(
                      gradient: LinearGradient(
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                        colors: isDark
                            ? [
                                Color.lerp(
                                  const Color(0xFF0A0E1A),
                                  seedColor,
                                  0.14,
                                )!,
                                Color.lerp(
                                  const Color(0xFF11182A),
                                  hsl.withHue((hsl.hue + 32) % 360).toColor(),
                                  0.16,
                                )!,
                                Color.lerp(
                                  const Color(0xFF0B101D),
                                  hsl.withHue((hsl.hue + 320) % 360).toColor(),
                                  0.12,
                                )!,
                              ]
                            : [
                                Color.lerp(
                                  const Color(0xFFF6F8FC),
                                  seedColor,
                                  0.14,
                                )!,
                                Color.lerp(
                                  const Color(0xFFF9F7FD),
                                  hsl.withHue((hsl.hue + 36) % 360).toColor(),
                                  0.12,
                                )!,
                                Color.lerp(
                                  const Color(0xFFF3F8FA),
                                  hsl.withHue((hsl.hue + 320) % 360).toColor(),
                                  0.10,
                                )!,
                              ],
                      ),
                    ),
                  ),
                  Positioned(
                    top: -90,
                    left: -70,
                    child: _GlowOrb(color: orb1, size: 280),
                  ),
                  Positioned(
                    top: 220,
                    right: -90,
                    child: _GlowOrb(color: orb2, size: 260),
                  ),
                  Positioned(
                    bottom: -80,
                    left: 40,
                    child: _GlowOrb(color: orb3, size: 250),
                  ),
                ],
              ),
            ),
          )
        else
          const SizedBox.shrink(),
        child,
      ],
    );
  }
}

class _GlowOrb extends StatelessWidget {
  const _GlowOrb({required this.color, required this.size});

  final Color color;
  final double size;

  @override
  Widget build(BuildContext context) {
    return IgnorePointer(
      child: Container(
        width: size,
        height: size,
        decoration: BoxDecoration(
          shape: BoxShape.circle,
          gradient: RadialGradient(colors: [color, color.withValues(alpha: 0)]),
        ),
      ),
    );
  }
}

/// 悬浮毛玻璃胶囊容器（用于液态玻璃底栏）
class LiquidGlassDock extends StatelessWidget {
  const LiquidGlassDock({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 0, 14, 10),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(28),
          child: BackdropFilter(
            filter: ImageFilter.blur(sigmaX: 22, sigmaY: 22),
            child: DecoratedBox(
              decoration: BoxDecoration(
                color: isDark
                    ? Colors.white.withValues(alpha: 0.10)
                    : Colors.white.withValues(alpha: 0.72),
                borderRadius: BorderRadius.circular(28),
                border: Border.all(
                  color: Colors.white.withValues(alpha: isDark ? 0.20 : 0.85),
                  width: 1.2,
                ),
                boxShadow: [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: isDark ? 0.35 : 0.08),
                    blurRadius: 20,
                    offset: const Offset(0, 8),
                  ),
                ],
              ),
              child: child,
            ),
          ),
        ),
      ),
    );
  }
}
