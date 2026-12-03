import 'dart:ui';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../l10n/app_strings.dart';

/// SafeCode 统一设计系统（标准精致卡片模式 + 液态玻璃 Liquid Glass 模式）：
/// 统一全应用圆角 (20px)、表面层次、描边、分组卡片、导航栏与弹窗语言，消除页面间割裂感。
class LiquidGlassTheme {
  static const double cardRadius = 18;

  static Color standardCanvas(Brightness brightness) =>
      brightness == Brightness.dark
      ? const Color(0xFF0D1017)
      : const Color(0xFFF3F5F9);

  static Route<void> glassPageRoute(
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
      final canvas = standardCanvas(brightness);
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
        ? const Color(0xFF1A2236).withValues(alpha: 0.54)
        : Colors.white.withValues(alpha: 0.60);
    final glassStrongFill = isDark
        ? const Color(0xFF141B2B).withValues(alpha: 0.84)
        : Colors.white.withValues(alpha: 0.84);
    final specularBorder = Colors.white.withValues(alpha: isDark ? 0.22 : 0.82);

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
          side: BorderSide(color: specularBorder, width: 1.0),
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
        indicatorColor: Color.alphaBlend(
          seedColor.withValues(alpha: isDark ? 0.32 : 0.16),
          isDark ? const Color(0xFF353E55) : const Color(0xFFF4F7FF),
        ),
      ),
    );
  }
}

/// 统一分组卡片组件（用于设置、生成器选项等，彻底消除平铺列表的割裂感）
class AppGroupedSection extends StatelessWidget {
  const AppGroupedSection({
    super.key,
    this.title,
    this.leadingIcon,
    this.collapsible = false,
    required this.children,
  });

  final String? title;
  final IconData? leadingIcon;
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
    Widget surface(Widget child, {EdgeInsetsGeometry? margin}) {
      return Card(
        margin: margin,
        clipBehavior: Clip.antiAlias,
        child: theme.scaffoldBackgroundColor == Colors.transparent
            ? _GlassFinish(radius: LiquidGlassTheme.cardRadius, child: child)
            : child,
      );
    }

    if (collapsible && title != null) {
      final isDark = theme.brightness == Brightness.dark;
      return surface(
        margin: const EdgeInsets.symmetric(horizontal: 2, vertical: 3.5),
        ExpansionTile(
          key: PageStorageKey<String>('settings:$title'),
          shape: const Border(),
          collapsedShape: const Border(),
          visualDensity: const VisualDensity(vertical: -1),
          minTileHeight: 52,
          tilePadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 0),
          leading: leadingIcon == null
              ? null
              : Container(
                  width: 30,
                  height: 30,
                  decoration: BoxDecoration(
                    color: theme.colorScheme.primary.withValues(
                      alpha: isDark ? 0.22 : 0.11,
                    ),
                    borderRadius: BorderRadius.circular(9),
                  ),
                  child: Icon(
                    leadingIcon,
                    size: 17,
                    color: isDark
                        ? Color.lerp(
                            theme.colorScheme.primary,
                            Colors.white,
                            0.28,
                          )
                        : theme.colorScheme.primary,
                  ),
                ),
          title: Text(
            ui(context, title!),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w600,
              fontSize: 15,
            ),
          ),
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
              ui(context, title!),
              style: theme.textTheme.labelLarge?.copyWith(
                fontWeight: FontWeight.w600,
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        surface(Column(children: rows)),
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
    this.fallbackColor,
  });

  final bool enabled;
  final Color seedColor;
  final Widget child;
  final Color? fallbackColor;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final hsl = HSLColor.fromColor(seedColor);
    final orb1 = seedColor.withValues(alpha: isDark ? 0.29 : 0.21);
    final orb2 = hsl
        .withHue((hsl.hue + 48) % 360)
        .toColor()
        .withValues(alpha: isDark ? 0.23 : 0.16);
    final orb3 = hsl
        .withHue((hsl.hue + 310) % 360)
        .toColor()
        .withValues(alpha: isDark ? 0.17 : 0.13);

    return Stack(
      fit: StackFit.expand,
      children: [
        if (enabled)
          Positioned.fill(
            child: IgnorePointer(
              child: RepaintBoundary(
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
                                    hsl
                                        .withHue((hsl.hue + 320) % 360)
                                        .toColor(),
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
                                    hsl
                                        .withHue((hsl.hue + 320) % 360)
                                        .toColor(),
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
            ),
          )
        else if (fallbackColor case final color?)
          Positioned.fill(child: ColoredBox(color: color))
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

/// 轻量化液态玻璃表面：45° 对角双向高光折射边 + 顶部柔光 + 轻微底部景深，无 BackdropFilter 保证 120Hz 滑动流畅
class _GlassFinish extends StatelessWidget {
  const _GlassFinish({required this.radius, required this.child});

  final double radius;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return CustomPaint(
      foregroundPainter: _LiquidCapsuleRim(
        radius: radius,
        isDark: dark,
        intensity: dark ? 0.78 : 0.86,
      ),
      child: DecoratedBox(
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(radius),
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            stops: const [0.0, 0.42, 1.0],
            colors: dark
                ? [
                    Colors.white.withValues(alpha: 0.10),
                    Colors.white.withValues(alpha: 0.02),
                    Colors.black.withValues(alpha: 0.06),
                  ]
                : [
                    Colors.white.withValues(alpha: 0.44),
                    Colors.white.withValues(alpha: 0.10),
                    Colors.white.withValues(alpha: 0.22),
                  ],
          ),
        ),
        child: child,
      ),
    );
  }
}

/// The floating dock is the one surface that blurs scrolling content.
class LiquidGlassDock extends StatelessWidget {
  const LiquidGlassDock({super.key, required this.child});

  final Widget child;
  static final _blur = ImageFilter.blur(sigmaX: 12, sigmaY: 12);
  static const _radius = 30.0;

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    const borderRadius = BorderRadius.all(Radius.circular(_radius));
    return RepaintBoundary(
      child: SafeArea(
        top: false,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 10),
          child: DecoratedBox(
            decoration: BoxDecoration(
              borderRadius: borderRadius,
              boxShadow: [
                BoxShadow(
                  color: const Color(0xFF0E172A)
                      .withValues(alpha: isDark ? 0.34 : 0.10),
                  blurRadius: 22,
                  spreadRadius: -2,
                  offset: const Offset(0, 7),
                ),
                BoxShadow(
                  color: const Color(0xFF0E172A)
                      .withValues(alpha: isDark ? 0.16 : 0.04),
                  blurRadius: 6,
                  offset: const Offset(0, 2),
                ),
              ],
            ),
            child: ClipRRect(
              borderRadius: borderRadius,
              child: BackdropFilter(
                filter: _blur,
                child: Material(
                  color: isDark
                      ? const Color(0xFF1A2234).withValues(alpha: 0.44)
                      : Colors.white.withValues(alpha: 0.48),
                  child: _GlassFinish(radius: _radius, child: child),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class LiquidGlassNavDestination {
  const LiquidGlassNavDestination({
    required this.icon,
    required this.selectedIcon,
    required this.label,
  });

  final IconData icon;
  final IconData selectedIcon;
  final String label;
}

/// 悬浮液态玻璃胶囊底栏：
/// - 全圆角 Stadium 悬浮胶囊 + 中低强度高通透 BackdropFilter + 立体高光描边
/// - 包裹「图标 + 文字」的内嵌液态玻璃气泡（Liquid Pill）
/// - 支持点击平滑弹性滑动与手指横向拖拽连续切换，移动时呈膨胀高透水滴折射态
class LiquidGlassNavBar extends StatefulWidget {
  const LiquidGlassNavBar({
    super.key,
    required this.selectedIndex,
    required this.onDestinationSelected,
    required this.destinations,
  });

  final int selectedIndex;
  final ValueChanged<int> onDestinationSelected;
  final List<LiquidGlassNavDestination> destinations;

  @override
  State<LiquidGlassNavBar> createState() => _LiquidGlassNavBarState();
}

class _LiquidGlassNavBarState extends State<LiquidGlassNavBar>
    with TickerProviderStateMixin {
  static const double _barHeight = 58;
  static const double _pillInset = 4.0;
  static final _barBlur = ImageFilter.blur(sigmaX: 10, sigmaY: 10);

  late final AnimationController _posController;
  late final AnimationController _morphController;
  double _fromIndex = 0;
  double _toIndex = 0;
  double? _dragIndex;
  int _lastHapticIndex = 0;

  @override
  void initState() {
    super.initState();
    _fromIndex = widget.selectedIndex.toDouble();
    _toIndex = widget.selectedIndex.toDouble();
    _lastHapticIndex = widget.selectedIndex;
    _posController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 340),
      value: 1,
    );
    _morphController = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 220),
      reverseDuration: const Duration(milliseconds: 260),
      value: 0,
    );
  }

  @override
  void didUpdateWidget(covariant LiquidGlassNavBar oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.selectedIndex != widget.selectedIndex && _dragIndex == null) {
      _animateToIndex(widget.selectedIndex);
    }
  }

  @override
  void dispose() {
    _posController.dispose();
    _morphController.dispose();
    super.dispose();
  }

  double get _currentIndex {
    if (_dragIndex != null) return _dragIndex!;
    final t = Curves.easeOutBack.transform(
      _posController.value.clamp(0.0, 1.0),
    );
    return lerpDouble(_fromIndex, _toIndex, t) ?? _toIndex;
  }

  void _animateToIndex(int target) {
    final start = _currentIndex;
    _fromIndex = start;
    _toIndex = target.toDouble();
    _lastHapticIndex = target;
    _posController.forward(from: 0);
    _morphController.forward().then((_) {
      if (mounted && _dragIndex == null) {
        _morphController.reverse();
      }
    });
  }

  void _handleTap(int index) {
    if (index == widget.selectedIndex) {
      _morphController.forward().then((_) {
        if (mounted && _dragIndex == null) {
          _morphController.reverse();
        }
      });
      widget.onDestinationSelected(index);
      return;
    }
    HapticFeedback.selectionClick();
    _animateToIndex(index);
    widget.onDestinationSelected(index);
  }

  double _dxToIndex(double dx, double innerWidth) {
    final count = widget.destinations.length;
    if (count <= 1 || innerWidth <= 0) return 0;
    final slotWidth = innerWidth / count;
    final raw = (dx - slotWidth / 2) / slotWidth;
    return raw.clamp(0.0, (count - 1).toDouble());
  }

  void _onDragStart(DragStartDetails details, double innerWidth) {
    setState(() {
      _dragIndex = _dxToIndex(details.localPosition.dx, innerWidth);
    });
    _morphController.forward();
  }

  void _onDragUpdate(DragUpdateDetails details, double innerWidth) {
    final next = _dxToIndex(details.localPosition.dx, innerWidth);
    final rounded = next.round();
    if (rounded != _lastHapticIndex) {
      _lastHapticIndex = rounded;
      HapticFeedback.selectionClick();
    }
    setState(() {
      _dragIndex = next;
    });
  }

  void _onDragEnd() {
    final current = _dragIndex;
    if (current == null) return;
    final target = current.round().clamp(0, widget.destinations.length - 1);
    setState(() {
      _fromIndex = current;
      _toIndex = target.toDouble();
      _dragIndex = null;
    });
    _posController.forward(from: 0);
    _morphController.reverse();
    if (target != widget.selectedIndex) {
      widget.onDestinationSelected(target);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final primary = theme.colorScheme.primary;
    final count = widget.destinations.length;
    final outerRadius = _barHeight / 2;

    return RepaintBoundary(
      child: SafeArea(
        top: false,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(18, 0, 18, 10),
          child: DecoratedBox(
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(outerRadius),
              boxShadow: [
                BoxShadow(
                  color: const Color(0xFF0E172A)
                      .withValues(alpha: isDark ? 0.34 : 0.08),
                  blurRadius: 20,
                  spreadRadius: -2,
                  offset: const Offset(0, 6),
                ),
                BoxShadow(
                  color: const Color(0xFF0E172A)
                      .withValues(alpha: isDark ? 0.14 : 0.04),
                  blurRadius: 6,
                  offset: const Offset(0, 2),
                ),
              ],
            ),
            child: Stack(
              clipBehavior: Clip.none,
              children: [
                // 底层：裁剪后的通透磨砂玻璃胶囊底壳
                Positioned.fill(
                  child: ClipRRect(
                    borderRadius: BorderRadius.circular(outerRadius),
                    child: BackdropFilter(
                      filter: _barBlur,
                      child: CustomPaint(
                        foregroundPainter: _LiquidCapsuleRim(
                          radius: outerRadius,
                          isDark: isDark,
                          intensity: 1.0,
                        ),
                        child: DecoratedBox(
                          decoration: BoxDecoration(
                            borderRadius: BorderRadius.circular(outerRadius),
                            gradient: LinearGradient(
                              begin: Alignment.topLeft,
                              end: Alignment.bottomRight,
                              colors: isDark
                                  ? [
                                      const Color(0xFF1F2840)
                                          .withValues(alpha: 0.48),
                                      const Color(0xFF151C2D)
                                          .withValues(alpha: 0.40),
                                    ]
                                  : [
                                      Colors.white.withValues(alpha: 0.54),
                                      Colors.white.withValues(alpha: 0.42),
                                    ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
                // 上层：不被裁切的液态水滴气泡（拖动时可自然膨胀微溢边缘）+ 透镜放大图标文字
                SizedBox(
                  height: _barHeight,
                  child: Padding(
                    padding: const EdgeInsets.all(_pillInset),
                    child: LayoutBuilder(
                      builder: (context, constraints) {
                        final innerWidth = constraints.maxWidth;
                        final innerHeight = constraints.maxHeight;
                        final slotWidth = innerWidth / count;

                        return GestureDetector(
                          behavior: HitTestBehavior.translucent,
                          onHorizontalDragStart: (d) =>
                              _onDragStart(d, innerWidth),
                          onHorizontalDragUpdate: (d) =>
                              _onDragUpdate(d, innerWidth),
                          onHorizontalDragEnd: (_) => _onDragEnd(),
                          onHorizontalDragCancel: _onDragEnd,
                          child: AnimatedBuilder(
                            animation: Listenable.merge([
                              _posController,
                              _morphController,
                            ]),
                            builder: (context, _) {
                              final activePos = _currentIndex.clamp(
                                0.0,
                                (count - 1).toDouble(),
                              );
                              final morph = Curves.easeOutCubic.transform(
                                _morphController.value,
                              );
                              final pillScaleX = 1.0 + 0.12 * morph;
                              final pillScaleY = 1.0 + 0.22 * morph;
                              final pillLeft = activePos * slotWidth;
                              final highlightedIndex = activePos.round();

                              return Stack(
                                clipBehavior: Clip.none,
                                children: [
                                  Positioned(
                                    left: pillLeft,
                                    top: 0,
                                    width: slotWidth,
                                    height: innerHeight,
                                    child: RepaintBoundary(
                                      child: Transform.scale(
                                        scaleX: pillScaleX,
                                        scaleY: pillScaleY,
                                        child: _LiquidPillIndicator(
                                          radius: innerHeight / 2,
                                          isDark: isDark,
                                          accent: primary,
                                          morph: morph,
                                        ),
                                      ),
                                    ),
                                  ),
                                  Row(
                                    children: [
                                      for (var i = 0; i < count; i++)
                                        Expanded(
                                          child: _LiquidNavTab(
                                            destination: widget.destinations[i],
                                            selected: i == highlightedIndex,
                                            isDark: isDark,
                                            accent: primary,
                                            lensScale:
                                                1.0 +
                                                0.14 *
                                                    morph *
                                                    (1.0 -
                                                        (i - activePos)
                                                            .abs()
                                                            .clamp(0.0, 1.0)),
                                            onTap: () => _handleTap(i),
                                          ),
                                        ),
                                    ],
                                  ),
                                ],
                              );
                            },
                          ),
                        );
                      },
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _LiquidPillIndicator extends StatelessWidget {
  const _LiquidPillIndicator({
    required this.radius,
    required this.isDark,
    required this.accent,
    required this.morph,
  });

  final double radius;
  final bool isDark;
  final Color accent;
  final double morph;

  @override
  Widget build(BuildContext context) {
    final borderRadius = BorderRadius.circular(radius);
    // 静态时：纯净清透的浅灰/淡主题色内嵌胶囊；移动拖拽时：转为高亮高透液态水滴折射态
    final staticColor = isDark
        ? Colors.white.withValues(alpha: 0.16)
        : Color.lerp(
            const Color(0xFF0F172A).withValues(alpha: 0.065),
            accent.withValues(alpha: 0.14),
            0.45,
          )!;
    final morphColor = isDark
        ? Colors.white.withValues(alpha: 0.10)
        : Colors.white.withValues(alpha: 0.36);
    final fillColor = Color.lerp(staticColor, morphColor, morph)!;

    return CustomPaint(
      foregroundPainter: _LiquidCapsuleRim(
        radius: radius,
        isDark: isDark,
        intensity: 0.45 + 0.75 * morph,
        tint: morph > 0.05 ? accent : null,
      ),
      child: DecoratedBox(
        decoration: BoxDecoration(
          borderRadius: borderRadius,
          color: fillColor,
          boxShadow: morph > 0.05
              ? [
                  BoxShadow(
                    color: (isDark ? Colors.black : accent).withValues(
                      alpha: (isDark ? 0.20 : 0.12) * morph,
                    ),
                    blurRadius: 12 * morph,
                    spreadRadius: -2,
                    offset: Offset(0, 2 * morph),
                  ),
                ]
              : null,
        ),
      ),
    );
  }
}

class _LiquidNavTab extends StatelessWidget {
  const _LiquidNavTab({
    required this.destination,
    required this.selected,
    required this.isDark,
    required this.accent,
    required this.lensScale,
    required this.onTap,
  });

  final LiquidGlassNavDestination destination;
  final bool selected;
  final bool isDark;
  final Color accent;
  final double lensScale;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final activeColor = isDark
        ? Color.lerp(accent, Colors.white, 0.32)!
        : accent;
    final inactiveColor = isDark
        ? Colors.white.withValues(alpha: 0.70)
        : const Color(0xFF333B4A).withValues(alpha: 0.82);
    final color = selected ? activeColor : inactiveColor;

    return Semantics(
      button: true,
      selected: selected,
      label: destination.label,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: onTap,
        child: Center(
          child: Transform.scale(
            scale: lensScale,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                Icon(
                  selected ? destination.selectedIcon : destination.icon,
                  size: 22.5,
                  color: color,
                ),
                const SizedBox(height: 2),
                Text(
                  destination.label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 10.5,
                    height: 1.15,
                    fontWeight: selected ? FontWeight.w600 : FontWeight.w500,
                    color: color,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// 45° 对角双向曲面玻璃高光描边（参考 AndroidLiquidGlass 45° specular highlight）
class _LiquidCapsuleRim extends CustomPainter {
  const _LiquidCapsuleRim({
    required this.radius,
    required this.isDark,
    required this.intensity,
    this.tint,
  });

  final double radius;
  final bool isDark;
  final double intensity;
  final Color? tint;

  @override
  void paint(Canvas canvas, Size size) {
    final bounds = Offset.zero & size;
    final clampedRadius = radius.clamp(0.0, size.height / 2);
    final rim = RRect.fromRectAndRadius(
      bounds.deflate(0.55),
      Radius.circular((clampedRadius - 0.55).clamp(0.0, size.height / 2)),
    );

    final topAlpha = ((isDark ? 0.42 : 0.96) * intensity).clamp(0.0, 1.0);
    final midAlpha = ((isDark ? 0.08 : 0.28) * intensity).clamp(0.0, 1.0);
    final bottomAlpha = ((isDark ? 0.24 : 0.72) * intensity).clamp(0.0, 1.0);
    final sideColor = tint != null
        ? Color.lerp(Colors.white, tint, 0.32)!
        : Colors.white;

    canvas.drawRRect(
      rim,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = isDark ? 0.95 : 1.05
        ..shader = LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          stops: const [0.0, 0.46, 1.0],
          colors: [
            Colors.white.withValues(alpha: topAlpha),
            sideColor.withValues(alpha: midAlpha),
            Colors.white.withValues(alpha: bottomAlpha),
          ],
        ).createShader(bounds),
    );
  }

  @override
  bool shouldRepaint(_LiquidCapsuleRim oldDelegate) =>
      radius != oldDelegate.radius ||
      isDark != oldDelegate.isDark ||
      intensity != oldDelegate.intensity ||
      tint != oldDelegate.tint;
}
