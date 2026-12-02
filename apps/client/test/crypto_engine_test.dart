import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:safecode/core/crypto/crypto_engine.dart';
import 'package:safecode/core/crypto/crypto_models.dart';
import 'package:safecode/core/crypto/password_generator.dart';
import 'package:safecode/core/crypto/totp_engine.dart';

void main() {
  final engine = DartCryptoEngine();

  group('DartCryptoEngine', () {
    test('Argon2id + HKDF separates authKey and MEK deterministically', () async {
      final salt = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
      final params = KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: salt,
      );

      final m1 = await engine.deriveMasterKeyMaterial(
        masterPassword: 'Correct-Horse-Battery-Staple!',
        params: params,
        enforceMinParams: false,
      );
      final m2 = await engine.deriveMasterKeyMaterial(
        masterPassword: 'Correct-Horse-Battery-Staple!',
        params: params,
        enforceMinParams: false,
      );

      expect(m1.authKey, equals(m2.authKey));
      expect(m1.masterEncryptionKey, equals(m2.masterEncryptionKey));
      expect(m1.authKey, isNot(equals(m1.masterEncryptionKey)));

      m1.zeroize();
      expect(m1.isDisposed, isTrue);
      expect(m1.authKey.every((b) => b == 0), isTrue);
      expect(m1.masterEncryptionKey.every((b) => b == 0), isTrue);
      m2.zeroize();
    });

    test('Rejects weak KDF parameters in production mode', () async {
      final weakParams = KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: engine.generateRandomBytes(32),
      );
      expect(
        () => engine.deriveMasterKeyMaterial(
          masterPassword: 'StrongPassword123!',
          params: weakParams,
          enforceMinParams: true,
        ),
        throwsA(
          isA<SafeCodeCryptoException>()
              .having((e) => e.code, 'code', CryptoErrorCode.weakKdfParams),
        ),
      );
    });

    test('Rejects oversized Argon2id parameters before deriving a key', () async {
      for (final (memory, iterations, lanes) in [
        (256 * 1024 + 1, 1, 1),
        (1024, 11, 1),
        (1024, 1, 9),
      ]) {
        await expectLater(
          engine.deriveMasterKeyMaterial(
            masterPassword: 'fixture',
            params: KdfParams(
              memoryKiB: memory,
              iterations: iterations,
              parallelism: lanes,
              salt: Uint8List(32),
            ),
            enforceMinParams: false,
          ),
          throwsFormatException,
        );
      }
    });

    test('XChaCha20-Poly1305 & AES-256-GCM round-trip, tamper & AAD detection',
        () async {
      final key = engine.generateRandomBytes(32);
      final plaintext = Uint8List.fromList(utf8.encode('TopSecretPayload-测试'));
      final aad = Uint8List.fromList(utf8.encode('safecode:v1:item:1'));
      final wrongAad = Uint8List.fromList(utf8.encode('safecode:v1:item:2'));

      for (final algo in AeadAlgorithm.values) {
        final box = await engine.encrypt(
          plaintext: plaintext,
          key: key,
          aad: aad,
          algorithm: algo,
        );
        final decrypted = await engine.decrypt(box: box, key: key, aad: aad);
        expect(decrypted, equals(plaintext));

        // AAD 不匹配必须拒绝
        expect(
          () => engine.decrypt(box: box, key: key, aad: wrongAad),
          throwsA(
            isA<SafeCodeCryptoException>().having(
              (e) => e.code,
              'code',
              CryptoErrorCode.authenticationFailed,
            ),
          ),
        );

        // 篡改密文 1 bit 必须拒绝
        final tamperedCipher = Uint8List.fromList(box.ciphertext);
        tamperedCipher[0] ^= 0x01;
        final tamperedBox = EncryptedBox(
          algorithm: box.algorithm,
          nonce: box.nonce,
          ciphertext: tamperedCipher,
          mac: box.mac,
        );
        expect(
          () => engine.decrypt(box: tamperedBox, key: key, aad: aad),
          throwsA(isA<SafeCodeCryptoException>()),
        );
      }
    });

    test('Recovery key Base32 format and parse round-trip', () {
      final raw = engine.generateRandomBytes(32);
      final formatted = engine.formatRecoveryKey(raw);
      expect(formatted.contains('-'), isTrue);
      final parsed = engine.parseRecoveryKey(formatted);
      expect(parsed, equals(raw));
    });

    test('2SKD with 128-bit Secret Key produces distinct keys', () async {
      final salt = Uint8List.fromList(List<int>.generate(32, (i) => i + 3));
      final params = KdfParams(
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
        salt: salt,
      );
      final sk = engine.generateRandomBytes(16);

      final withoutSk = await engine.deriveMasterKeyMaterial(
        masterPassword: 'SameMasterPassword!',
        params: params,
        enforceMinParams: false,
      );
      final withSk = await engine.deriveMasterKeyMaterial(
        masterPassword: 'SameMasterPassword!',
        params: params,
        secretKey: sk,
        accountId: 'user-001',
        enforceMinParams: false,
      );

      expect(withSk.authKey, isNot(equals(withoutSk.authKey)));
      expect(
        withSk.masterEncryptionKey,
        isNot(equals(withoutSk.masterEncryptionKey)),
      );
      withoutSk.zeroize();
      withSk.zeroize();
    });

    test('IdentityKeyPair X25519/Ed25519 sign and verify', () async {
      final kp = await engine.generateIdentityKeyPair();
      expect(kp.x25519PublicKey.length, 32);
      expect(kp.ed25519PublicKey.length, 32);

      final msg = Uint8List.fromList(utf8.encode('safecode-manifest-v2'));
      final sig = await engine.ed25519Sign(seed: kp.ed25519Seed, message: msg);
      expect(
        await engine.ed25519Verify(
          publicKey: kp.ed25519PublicKey,
          message: msg,
          signature: sig,
        ),
        isTrue,
      );

      final tampered = Uint8List.fromList(utf8.encode('safecode-manifest-v3'));
      expect(
        await engine.ed25519Verify(
          publicKey: kp.ed25519PublicKey,
          message: tampered,
          signature: sig,
        ),
        isFalse,
      );
      kp.zeroize();
    });
  });

  group('PasswordGenerator', () {
    final generator = PasswordGenerator();

    test('Generates password respecting length and excluding ambiguous chars', () {
      final pwd = generator.generatePassword(
        const PasswordGeneratorOptions(
          length: 32,
          excludeAmbiguous: true,
        ),
      );
      expect(pwd.length, 32);
      expect(RegExp(r'[0Ool1I|]').hasMatch(pwd), isFalse);
      for (final category in [r'[A-Z]', r'[a-z]', r'\d', r'[^a-zA-Z0-9]']) {
        expect(pwd, matches(category));
      }
      final strength = generator.evaluateStrength(pwd);
      expect(strength.score, greaterThanOrEqualTo(80));
    });

    test('Generates passphrase and PIN', () {
      final phrase = generator.generatePassphrase(wordCount: 5);
      expect(phrase.split('-').length, 5);
      final pin = generator.generatePin(length: 6);
      expect(RegExp(r'^\d{6}$').hasMatch(pin), isTrue);
      expect(
        generator.generatePassphrase(
          wordCount: 2, separator: '🍀', capitalize: false, includeNumber: false,
        ),
        matches(r'^[a-z]+🍀[a-z]+🍀[a-z]+$'),
      );
    });
  });

  group('TotpEngine (RFC 6238)', () {
    test('Matches RFC 6238 SHA-1 official test vector at t=59', () async {
      // RFC 6238: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
      const config = TotpConfig(
        secretBase32: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        digits: 8,
        period: 30,
        algorithm: TotpAlgorithm.sha1,
      );
      final code = await TotpEngine.generateCode(
        config,
        now: DateTime.fromMillisecondsSinceEpoch(59 * 1000, isUtc: true),
      );
      expect(code, '94287082');
    });

    test('Parses otpauth URI', () {
      final cfg = TotpConfig.tryParse(
        'otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30',
      );
      expect(cfg, isNotNull);
      expect(cfg!.issuer, 'Example');
      expect(cfg.accountName, 'alice@example.com');
      expect(cfg.secretBase32, 'JBSWY3DPEHPK3PXP');
    });
  });
}
