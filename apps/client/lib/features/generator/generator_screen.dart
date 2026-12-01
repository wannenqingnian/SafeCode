import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/state/vault_providers.dart';
import '../../core/theme/liquid_glass.dart';
import 'generator_preferences.dart';

class GeneratorScreen extends ConsumerStatefulWidget {
  const GeneratorScreen({super.key});

  @override
  ConsumerState<GeneratorScreen> createState() => _GeneratorScreenState();
}

class _GeneratorScreenState extends ConsumerState<GeneratorScreen> {
  GeneratorPreferences? _preferences;
  String _currentValue = '';

  @override
  void initState() {
    super.initState();
    _restore();
  }

  Future<void> _restore() async {
    GeneratorPreferences preferences;
    try {
      preferences = await ref
          .read(generatorPreferencesProvider)
          .load()
          .timeout(const Duration(seconds: 2));
    } catch (_) {
      // Device storage may be unavailable; keep the generator usable.
      preferences = const GeneratorPreferences();
    }
    if (mounted) _regenerate(preferences);
  }

  void _regenerate(GeneratorPreferences preferences) {
    setState(() {
      _preferences = preferences;
      _currentValue = preferences.generate(ref.read(passwordGeneratorProvider));
    });
  }

  void _change(GeneratorPreferences preferences) {
    _regenerate(preferences);
    _save();
  }

  void _save() => ref.read(generatorPreferencesProvider).save(_preferences!);

  @override
  Widget build(BuildContext context) {
    final preferences = _preferences;
    if (preferences == null) {
      return Scaffold(
        appBar: AppBar(title: Text(ui(context, "密码生成器"))),
        body: const Center(child: CircularProgressIndicator()),
      );
    }
    final options = preferences.password;
    final gen = ref.watch(passwordGeneratorProvider);
    final strength = gen.evaluateStrength(_currentValue);
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(title: Text(ui(context, "密码生成器"))),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 112),
        children: [
          SegmentedButton<GeneratorMode>(
            showSelectedIcon: false,
            segments: [
              ButtonSegment(
                value: GeneratorMode.password,
                label: Text(ui(context, "随机密码")),
              ),
              ButtonSegment(
                value: GeneratorMode.passphrase,
                label: Text(ui(context, "可读口令")),
              ),
              ButtonSegment(
                value: GeneratorMode.pin,
                label: Text(ui(context, "PIN 码")),
              ),
            ],
            selected: {preferences.mode},
            onSelectionChanged: (s) =>
                _change(preferences.copyWith(mode: s.first)),
          ),
          const SizedBox(height: 14),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SelectableText(
                    _currentValue,
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 22,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  const SizedBox(height: 12),
                  LinearProgressIndicator(
                    value: strength.score / 100.0,
                    minHeight: 6,
                    borderRadius: BorderRadius.circular(4),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    ui(context, "强度: {0}/100 · 熵值约 {1} bits", [
                      strength.score,
                      strength.entropyBits,
                    ]),
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodySmall,
                  ),
                  const SizedBox(height: 16),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      OutlinedButton.icon(
                        onPressed: () => _regenerate(preferences),
                        icon: const Icon(Icons.refresh_rounded),
                        label: Text(ui(context, "重新生成")),
                      ),
                      const SizedBox(width: 12),
                      FilledButton.icon(
                        onPressed: () async {
                          final sec = ref.read(androidSecurityProvider);
                          await sec.copySensitive(_currentValue);
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                content: Text(
                                  ui(context, "密码 {0}", [
                                    ui(context, sec.copyFeedbackText),
                                  ]),
                                ),
                              ),
                            );
                          }
                        },
                        icon: const Icon(Icons.copy_rounded),
                        label: Text(ui(context, "安全复制")),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
          if (preferences.mode == GeneratorMode.password)
            AppGroupedSection(
              title: '生成选项',
              children: [
                ListTile(
                  title: Text(ui(context, "密码长度: {0}", [options.length])),
                  subtitle: Slider(
                    min: 8,
                    max: 64,
                    divisions: 56,
                    value: options.length.toDouble(),
                    onChanged: (v) => _regenerate(
                      preferences.copyWith(
                        password: options.copyWith(length: v.round()),
                      ),
                    ),
                    onChangeEnd: (_) => _save(),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "包含大写字母 (A-Z)")),
                  value: options.includeUppercase,
                  onChanged: (v) => _change(
                    preferences.copyWith(
                      password: options.copyWith(includeUppercase: v),
                    ),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "包含小写字母 (a-z)")),
                  value: options.includeLowercase,
                  onChanged: (v) => _change(
                    preferences.copyWith(
                      password: options.copyWith(includeLowercase: v),
                    ),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "包含数字 (0-9)")),
                  value: options.includeDigits,
                  onChanged: (v) => _change(
                    preferences.copyWith(
                      password: options.copyWith(includeDigits: v),
                    ),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "包含特殊符号 (!@#\$...)")),
                  value: options.includeSymbols,
                  onChanged: (v) => _change(
                    preferences.copyWith(
                      password: options.copyWith(includeSymbols: v),
                    ),
                  ),
                ),
                SwitchListTile(
                  title: Text(ui(context, "排除易混淆字符 (0, O, o, l, 1, I)")),
                  value: options.excludeAmbiguous,
                  onChanged: (v) => _change(
                    preferences.copyWith(
                      password: options.copyWith(excludeAmbiguous: v),
                    ),
                  ),
                ),
              ],
            )
          else if (preferences.mode == GeneratorMode.passphrase)
            AppGroupedSection(
              title: '口令选项',
              children: [
                ListTile(
                  title: Text(ui(context, "词数: {0}", [preferences.wordCount])),
                  subtitle: Slider(
                    min: 4,
                    max: 10,
                    divisions: 6,
                    value: preferences.wordCount.toDouble(),
                    onChanged: (v) =>
                        _regenerate(preferences.copyWith(wordCount: v.round())),
                    onChangeEnd: (_) => _save(),
                  ),
                ),
              ],
            )
          else
            AppGroupedSection(
              title: 'PIN 选项',
              children: [
                ListTile(
                  title: Text(
                    ui(context, "PIN 长度: {0}", [preferences.pinLength]),
                  ),
                  subtitle: Slider(
                    min: 4,
                    max: 12,
                    divisions: 8,
                    value: preferences.pinLength.toDouble(),
                    onChanged: (v) =>
                        _regenerate(preferences.copyWith(pinLength: v.round())),
                    onChangeEnd: (_) => _save(),
                  ),
                ),
              ],
            ),
        ],
      ),
    );
  }
}
