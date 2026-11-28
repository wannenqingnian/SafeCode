import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/crypto/password_generator.dart';
import '../../core/state/vault_providers.dart';
import '../../core/theme/liquid_glass.dart';

enum _GeneratorMode { password, passphrase, pin }

class GeneratorScreen extends ConsumerStatefulWidget {
  const GeneratorScreen({super.key});

  @override
  ConsumerState<GeneratorScreen> createState() => _GeneratorScreenState();
}

class _GeneratorScreenState extends ConsumerState<GeneratorScreen> {
  _GeneratorMode _mode = _GeneratorMode.password;
  PasswordGeneratorOptions _options = const PasswordGeneratorOptions();
  int _wordCount = 5;
  int _pinLength = 6;
  String _currentValue = '';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _regenerate());
  }

  void _regenerate() {
    final gen = ref.read(passwordGeneratorProvider);
    setState(() {
      _currentValue = switch (_mode) {
        _GeneratorMode.password => gen.generatePassword(_options),
        _GeneratorMode.passphrase => gen.generatePassphrase(wordCount: _wordCount),
        _GeneratorMode.pin => gen.generatePin(length: _pinLength),
      };
    });
  }

  @override
  Widget build(BuildContext context) {
    final gen = ref.watch(passwordGeneratorProvider);
    final strength = gen.evaluateStrength(_currentValue);
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(title: const Text('密码生成器')),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 112),
        children: [
          SegmentedButton<_GeneratorMode>(
            showSelectedIcon: false,
            segments: const [
              ButtonSegment(value: _GeneratorMode.password, label: Text('随机密码')),
              ButtonSegment(value: _GeneratorMode.passphrase, label: Text('可读口令')),
              ButtonSegment(value: _GeneratorMode.pin, label: Text('PIN 码')),
            ],
            selected: {_mode},
            onSelectionChanged: (s) {
              setState(() => _mode = s.first);
              _regenerate();
            },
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
                    '强度: ${strength.score}/100 · 熵值约 ${strength.entropyBits} bits',
                    textAlign: TextAlign.center,
                    style: theme.textTheme.bodySmall,
                  ),
                  const SizedBox(height: 16),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      OutlinedButton.icon(
                        onPressed: _regenerate,
                        icon: const Icon(Icons.refresh_rounded),
                        label: const Text('重新生成'),
                      ),
                      const SizedBox(width: 12),
                      FilledButton.icon(
                        onPressed: () async {
                          final sec = ref.read(androidSecurityProvider);
                          await sec.copySensitive(_currentValue);
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(content: Text('密码 ${sec.copyFeedbackText}')),
                            );
                          }
                        },
                        icon: const Icon(Icons.copy_rounded),
                        label: const Text('安全复制'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
          if (_mode == _GeneratorMode.password)
            AppGroupedSection(
              title: '生成选项',
              children: [
                ListTile(
                  title: Text('密码长度: ${_options.length}'),
                  subtitle: Slider(
                    min: 8,
                    max: 64,
                    divisions: 56,
                    value: _options.length.toDouble(),
                    onChanged: (v) {
                      setState(
                        () => _options = _options.copyWith(length: v.round()),
                      );
                      _regenerate();
                    },
                  ),
                ),
                SwitchListTile(
                  title: const Text('包含大写字母 (A-Z)'),
                  value: _options.includeUppercase,
                  onChanged: (v) {
                    setState(
                      () => _options = _options.copyWith(includeUppercase: v),
                    );
                    _regenerate();
                  },
                ),
                SwitchListTile(
                  title: const Text('包含小写字母 (a-z)'),
                  value: _options.includeLowercase,
                  onChanged: (v) {
                    setState(
                      () => _options = _options.copyWith(includeLowercase: v),
                    );
                    _regenerate();
                  },
                ),
                SwitchListTile(
                  title: const Text('包含数字 (0-9)'),
                  value: _options.includeDigits,
                  onChanged: (v) {
                    setState(
                      () => _options = _options.copyWith(includeDigits: v),
                    );
                    _regenerate();
                  },
                ),
                SwitchListTile(
                  title: const Text('包含特殊符号 (!@#\$...)'),
                  value: _options.includeSymbols,
                  onChanged: (v) {
                    setState(
                      () => _options = _options.copyWith(includeSymbols: v),
                    );
                    _regenerate();
                  },
                ),
                SwitchListTile(
                  title: const Text('排除易混淆字符 (0, O, o, l, 1, I)'),
                  value: _options.excludeAmbiguous,
                  onChanged: (v) {
                    setState(
                      () => _options = _options.copyWith(excludeAmbiguous: v),
                    );
                    _regenerate();
                  },
                ),
              ],
            )
          else if (_mode == _GeneratorMode.passphrase)
            AppGroupedSection(
              title: '口令选项',
              children: [
                ListTile(
                  title: Text('词数: $_wordCount'),
                  subtitle: Slider(
                    min: 4,
                    max: 10,
                    divisions: 6,
                    value: _wordCount.toDouble(),
                    onChanged: (v) {
                      setState(() => _wordCount = v.round());
                      _regenerate();
                    },
                  ),
                ),
              ],
            )
          else
            AppGroupedSection(
              title: 'PIN 选项',
              children: [
                ListTile(
                  title: Text('PIN 长度: $_pinLength'),
                  subtitle: Slider(
                    min: 4,
                    max: 12,
                    divisions: 8,
                    value: _pinLength.toDouble(),
                    onChanged: (v) {
                      setState(() => _pinLength = v.round());
                      _regenerate();
                    },
                  ),
                ),
              ],
            ),
        ],
      ),
    );
  }
}
