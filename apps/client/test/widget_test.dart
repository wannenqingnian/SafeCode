import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/features/generator/generator_screen.dart';

void main() {
  testWidgets('GeneratorScreen renders and switches modes cleanly',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      const ProviderScope(
        child: MaterialApp(home: GeneratorScreen()),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('密码生成器'), findsOneWidget);
    expect(find.text('随机密码'), findsOneWidget);
    expect(find.text('可读口令'), findsOneWidget);
    expect(find.text('PIN 码'), findsOneWidget);

    await tester.tap(find.text('PIN 码'));
    await tester.pumpAndSettle();
    expect(find.textContaining('PIN 长度'), findsOneWidget);
  });
}
