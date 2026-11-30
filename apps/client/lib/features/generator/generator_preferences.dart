import 'dart:convert';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../../core/crypto/password_generator.dart';

enum GeneratorMode { password, passphrase, pin }

class GeneratorPreferences {
  const GeneratorPreferences({
    this.mode = GeneratorMode.password,
    this.password = const PasswordGeneratorOptions(),
    this.wordCount = 5,
    this.pinLength = 6,
  });

  final GeneratorMode mode;
  final PasswordGeneratorOptions password;
  final int wordCount;
  final int pinLength;

  GeneratorPreferences copyWith({
    GeneratorMode? mode,
    PasswordGeneratorOptions? password,
    int? wordCount,
    int? pinLength,
  }) => GeneratorPreferences(
    mode: mode ?? this.mode,
    password: password ?? this.password,
    wordCount: wordCount ?? this.wordCount,
    pinLength: pinLength ?? this.pinLength,
  );

  String generate(PasswordGenerator generator) => switch (mode) {
    GeneratorMode.password => generator.generatePassword(password),
    GeneratorMode.passphrase => generator.generatePassphrase(
      wordCount: wordCount,
    ),
    GeneratorMode.pin => generator.generatePin(length: pinLength),
  };
}

final generatorPreferencesProvider = Provider<GeneratorPreferencesStore>(
  (_) => GeneratorPreferencesStore(),
);

class GeneratorPreferencesStore {
  static const _storage = FlutterSecureStorage(
    mOptions: MacOsOptions(usesDataProtectionKeychain: false),
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
    ),
  );
  static const _screenKey = 'safecode.generator.v1';
  static const _editorKey = 'safecode.generator.editor.v1';
  Future<void> _pending = Future.value();

  Future<GeneratorPreferences> load({bool editor = false}) async {
    final defaults = editor
        ? const GeneratorPreferences(
            password: PasswordGeneratorOptions(length: 16),
            wordCount: 4,
          )
        : const GeneratorPreferences();
    await _pending;
    try {
      final raw = await _storage.read(key: editor ? _editorKey : _screenKey);
      if (raw == null) return defaults;
      final data = jsonDecode(raw) as Map<String, dynamic>;
      int number(String key, int fallback, int min, int max) {
        final value = data[key];
        return value is int ? value.clamp(min, max) : fallback;
      }

      return defaults.copyWith(
        mode: GeneratorMode.values
            .where((mode) => mode.name == data['mode'])
            .firstOrNull,
        password: defaults.password.copyWith(
          length: number(
            'length',
            defaults.password.length,
            editor ? 6 : 8,
            64,
          ),
          includeUppercase: data['uppercase'] != false,
          includeLowercase: data['lowercase'] != false,
          includeDigits: data['digits'] != false,
          includeSymbols: data['symbols'] != false,
          excludeAmbiguous: data['excludeAmbiguous'] != false,
        ),
        wordCount: number('wordCount', defaults.wordCount, editor ? 3 : 4, 10),
        pinLength: number('pinLength', defaults.pinLength, 4, 12),
      );
    } catch (_) {
      return defaults;
    }
  }

  void save(GeneratorPreferences preferences, {bool editor = false}) {
    final password = preferences.password;
    _pending = _pending.then((_) async {
      try {
        await _storage.write(
          key: editor ? _editorKey : _screenKey,
          value: jsonEncode({
            'mode': preferences.mode.name,
            'length': password.length,
            'uppercase': password.includeUppercase,
            'lowercase': password.includeLowercase,
            'digits': password.includeDigits,
            'symbols': password.includeSymbols,
            'excludeAmbiguous': password.excludeAmbiguous,
            'wordCount': preferences.wordCount,
            'pinLength': preferences.pinLength,
          }),
        );
      } catch (_) {
        // The generator remains usable when device storage is unavailable.
      }
    });
  }
}
