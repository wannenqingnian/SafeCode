import 'dart:math';

import 'rust_argon2_ffi.dart';

enum PasswordStrengthLevel { veryWeak, weak, fair, strong, veryStrong }

class PasswordStrengthResult {
  const PasswordStrengthResult({
    required this.score,
    required this.entropyBits,
    required this.level,
    required this.feedback,
  });

  /// 0..100
  final int score;
  final double entropyBits;
  final PasswordStrengthLevel level;
  final List<String> feedback;
}

class PasswordGeneratorOptions {
  const PasswordGeneratorOptions({
    this.length = 20,
    this.includeUppercase = true,
    this.includeLowercase = true,
    this.includeDigits = true,
    this.includeSymbols = true,
    this.excludeAmbiguous = true,
  });

  final int length;
  final bool includeUppercase;
  final bool includeLowercase;
  final bool includeDigits;
  final bool includeSymbols;
  final bool excludeAmbiguous;

  PasswordGeneratorOptions copyWith({
    int? length,
    bool? includeUppercase,
    bool? includeLowercase,
    bool? includeDigits,
    bool? includeSymbols,
    bool? excludeAmbiguous,
  }) {
    return PasswordGeneratorOptions(
      length: length ?? this.length,
      includeUppercase: includeUppercase ?? this.includeUppercase,
      includeLowercase: includeLowercase ?? this.includeLowercase,
      includeDigits: includeDigits ?? this.includeDigits,
      includeSymbols: includeSymbols ?? this.includeSymbols,
      excludeAmbiguous: excludeAmbiguous ?? this.excludeAmbiguous,
    );
  }
}

/// 密码学安全随机密码生成器。
class PasswordGenerator {
  PasswordGenerator({Random? secureRandom})
      : _randomOverride = secureRandom;

  final Random? _randomOverride;
  late final Random _random = _randomOverride ?? Random.secure();
  late final _rust = _randomOverride == null &&
          const bool.fromEnvironment('SAFECODE_RUST_BETA') &&
          RustArgon2Ffi.isAvailable
      ? RustVaultCrypto.open()
      : null;

  static const _upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  static const _lower = 'abcdefghijklmnopqrstuvwxyz';
  static const _digits = '0123456789';
  static const _symbols = '!@#\$%^&*()-_=+[]{}|;:,.<>?';
  static const _ambiguous = '0Ool1I|';

  /// 内置可读口令词表（精选高区分度常用词）
  static const List<String> _wordlist = [
    'amber', 'anchor', 'apple', 'atlas', 'aurora', 'badge', 'bamboo', 'beacon',
    'breeze', 'bridge', 'cactus', 'canyon', 'cedar', 'cipher', 'cloud', 'cobalt',
    'comet', 'compass', 'coral', 'crater', 'crystal', 'cypress', 'delta', 'dolphin',
    'dragon', 'ember', 'emerald', 'falcon', 'fjord', 'forest', 'galaxy', 'garden',
    'glacier', 'granite', 'harbor', 'horizon', 'indigo', 'island', 'ivory', 'jasper',
    'jungle', 'kernel', 'lagoon', 'lantern', 'laurel', 'legend', 'lemon', 'lotus',
    'magnet', 'maple', 'marble', 'meadow', 'meteor', 'mirror', 'monarch', 'mountain',
    'nebula', 'nectar', 'nickel', 'nimbus', 'oasis', 'obsidian', 'ocean', 'olive',
    'onyx', 'oracle', 'orchid', 'osprey', 'oxygen', 'palace', 'panther', 'pebble',
    'phoenix', 'planet', 'plasma', 'prism', 'pulsar', 'quartz', 'quiver', 'radium',
    'raven', 'redwood', 'ripple', 'river', 'rocket', 'saffron', 'sapphire', 'saturn',
    'scarlet', 'sequoia', 'shadow', 'shield', 'sierra', 'silver', 'solstice', 'sparrow',
    'spectrum', 'sphinx', 'spiral', 'spruce', 'starlight', 'summit', 'sunrise', 'temple',
    'thistle', 'thunder', 'timber', 'topaz', 'torrent', 'tundra', 'twilight', 'valley',
    'velvet', 'verbena', 'vertex', 'violet', 'voyager', 'walnut', 'willow', 'winter',
    'zenith', 'zephyr', 'zircon', 'acorn', 'agate', 'alder', 'alpine', 'aspen',
  ];

  String generatePassword(PasswordGeneratorOptions options) {
    final len = options.length.clamp(4, 128);
    final pools = <String>[];

    String filter(String chars) {
      if (!options.excludeAmbiguous) return chars;
      return chars
          .split('')
          .where((c) => !_ambiguous.contains(c))
          .join();
    }

    if (options.includeUppercase) pools.add(filter(_upper));
    if (options.includeLowercase) pools.add(filter(_lower));
    if (options.includeDigits) pools.add(filter(_digits));
    if (options.includeSymbols) pools.add(filter(_symbols));

    if (pools.isEmpty) {
      pools.add(filter(_lower));
      pools.add(filter(_digits));
    }

    final rust = _rust;
    if (rust != null) return rust.generateSecret([len, pools], 0);

    final combined = pools.join();
    final chars = <String>[];

    // 保证每个选中的字符集至少出现 1 次
    for (final pool in pools) {
      if (chars.length < len && pool.isNotEmpty) {
        chars.add(pool[_nextSecureInt(pool.length)]);
      }
    }
    while (chars.length < len) {
      chars.add(combined[_nextSecureInt(combined.length)]);
    }

    // Fisher-Yates 洗牌（使用 CSPRNG）
    for (var i = chars.length - 1; i > 0; i--) {
      final j = _nextSecureInt(i + 1);
      final tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }

    return chars.join();
  }

  String generatePassphrase({
    int wordCount = 5,
    String separator = '-',
    bool capitalize = true,
    bool includeNumber = true,
  }) {
    final count = wordCount.clamp(3, 12);
    final rust = _rust;
    if (rust != null) {
      return rust.generateSecret({
        'count': count,
        'wordlist': _wordlist,
        'separator': separator,
        'capitalize': capitalize,
        'include_number': includeNumber,
      }, 1);
    }
    final words = <String>[];
    for (var i = 0; i < count; i++) {
      var word = _wordlist[_nextSecureInt(_wordlist.length)];
      if (capitalize) {
        word = '${word[0].toUpperCase()}${word.substring(1)}';
      }
      words.add(word);
    }
    if (includeNumber) {
      final numIdx = _nextSecureInt(words.length);
      words[numIdx] = '${words[numIdx]}${_nextSecureInt(90) + 10}';
    }
    return words.join(separator);
  }

  String generatePin({int length = 6}) {
    final len = length.clamp(4, 16);
    final rust = _rust;
    if (rust != null) return rust.generateSecret([len, [_digits]], 0);
    final sb = StringBuffer();
    for (var i = 0; i < len; i++) {
      sb.write(_nextSecureInt(10));
    }
    return sb.toString();
  }

  static const _feedback = [
    '请输入密码',
    '建议长度不少于 12 位',
    '建议混合大小写字母',
    '建议加入数字',
    '建议加入特殊字符或增加长度',
    '避免连续重复字符',
  ];

  PasswordStrengthResult evaluateStrength(String password) {
    final rust = _rust;
    if (rust != null) {
      final value = rust.evaluatePasswordStrength(password);
      return PasswordStrengthResult(
        score: value.score,
        entropyBits: value.entropyBits,
        level: _levelForScore(value.score),
        feedback: [
          for (var i = 0; i < _feedback.length; i++)
            if ((value.feedback & (1 << i)) != 0) _feedback[i],
        ],
      );
    }
    if (password.isEmpty) {
      return PasswordStrengthResult(
        score: 0,
        entropyBits: 0,
        level: PasswordStrengthLevel.veryWeak,
        feedback: [_feedback[0]],
      );
    }

    var poolSize = 0;
    final hasLower = RegExp(r'[a-z]').hasMatch(password);
    final hasUpper = RegExp(r'[A-Z]').hasMatch(password);
    final hasDigit = RegExp(r'[0-9]').hasMatch(password);
    final hasSymbol = RegExp(r'[^a-zA-Z0-9]').hasMatch(password);

    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasDigit) poolSize += 10;
    if (hasSymbol) poolSize += 32;

    final rawEntropy =
        poolSize > 0 ? password.length * (log(poolSize) / ln2) : 0.0;

    // 惩罚重复字符与简单递增模式
    final uniqueRatio = password.split('').toSet().length / password.length;
    var adjustedEntropy = rawEntropy * (0.5 + 0.5 * uniqueRatio);

    final feedback = <String>[];
    if (password.length < 12) {
      adjustedEntropy *= 0.75;
      feedback.add(_feedback[1]);
    }
    if (!hasUpper || !hasLower) {
      feedback.add(_feedback[2]);
    }
    if (!hasDigit) {
      feedback.add(_feedback[3]);
    }
    if (!hasSymbol && password.length < 16) {
      feedback.add(_feedback[4]);
    }
    if (RegExp(r'(.)\1{2,}').hasMatch(password)) {
      adjustedEntropy *= 0.8;
      feedback.add(_feedback[5]);
    }

    final score = ((adjustedEntropy / 100.0) * 100).round().clamp(0, 100);
    return PasswordStrengthResult(
      score: score,
      entropyBits: double.parse(adjustedEntropy.toStringAsFixed(1)),
      level: _levelForScore(score),
      feedback: feedback,
    );
  }

  static PasswordStrengthLevel _levelForScore(int score) => switch (score) {
    < 25 => PasswordStrengthLevel.veryWeak,
    < 45 => PasswordStrengthLevel.weak,
    < 65 => PasswordStrengthLevel.fair,
    < 85 => PasswordStrengthLevel.strong,
    _ => PasswordStrengthLevel.veryStrong,
  };

  /// 拒绝采样，消除取模偏差
  int _nextSecureInt(int max) {
    return _random.nextInt(max);
  }
}
