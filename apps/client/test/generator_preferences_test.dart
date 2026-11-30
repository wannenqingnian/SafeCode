import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/features/generator/generator_preferences.dart';
import 'package:safecode/features/generator/generator_screen.dart';

void main() {
  setUp(() => FlutterSecureStorage.setMockInitialValues({}));

  testWidgets('generator restores options after the app is recreated', (
    tester,
  ) async {
    Future<void> openGenerator() async {
      await tester.pumpWidget(
        const ProviderScope(child: MaterialApp(home: GeneratorScreen())),
      );
      await tester.pumpAndSettle();
    }

    await openGenerator();
    await tester.tap(find.textContaining('包含大写字母'));
    await tester.pumpAndSettle();
    final passwordSlider = tester.widget<Slider>(find.byType(Slider));
    passwordSlider.onChanged!(32);
    passwordSlider.onChangeEnd!(32);
    await tester.pumpAndSettle();
    await tester.tap(find.text('可读口令'));
    await tester.pumpAndSettle();
    final wordSlider = tester.widget<Slider>(find.byType(Slider));
    wordSlider.onChanged!(7);
    wordSlider.onChangeEnd!(7);
    await tester.pumpAndSettle();
    await tester.tap(find.text('PIN 码'));
    await tester.pumpAndSettle();
    final pinSlider = tester.widget<Slider>(find.byType(Slider));
    pinSlider.onChanged!(9);
    pinSlider.onChangeEnd!(9);
    await tester.pumpAndSettle();

    await tester.pumpWidget(const SizedBox.shrink());
    await openGenerator();
    expect(find.text('PIN 长度: 9'), findsOneWidget);
    expect(
      tester.widget<SelectableText>(find.byType(SelectableText)).data,
      matches(r'^\d{9}$'),
    );
    await tester.tap(find.text('可读口令'));
    await tester.pumpAndSettle();
    expect(find.text('词数: 7'), findsOneWidget);
    await tester.tap(find.text('随机密码'));
    await tester.pumpAndSettle();
    expect(find.text('密码长度: 32'), findsOneWidget);
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile).first).value,
      isFalse,
    );
  });

  test(
    'item editor remembers its own settings and stores only configuration',
    () async {
      final store = GeneratorPreferencesStore();
      final editor = await store.load(editor: true);
      expect(editor.password.length, 16);
      store.save(
        editor.copyWith(mode: GeneratorMode.passphrase, wordCount: 3),
        editor: true,
      );
      final savedEditor = await store.load(editor: true);
      expect(savedEditor.mode, GeneratorMode.passphrase);
      expect(savedEditor.wordCount, 3);

      final restored = await GeneratorPreferencesStore().load(editor: true);
      expect(restored.wordCount, 3);
      expect((await store.load()).password.length, 20);
      final stored = await const FlutterSecureStorage().readAll();
      expect(
        (jsonDecode(stored.values.single) as Map).keys,
        unorderedEquals([
          'mode',
          'length',
          'uppercase',
          'lowercase',
          'digits',
          'symbols',
          'excludeAmbiguous',
          'wordCount',
          'pinLength',
        ]),
      );
    },
  );
}
