import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

import '../vault/vault_models.dart';

// These operations are called only after the desktop verifies the master password.
class DesktopPasskey {
  static final _random = Random.secure();
  static const _ecOid = '1.2.840.10045.2.1';
  static const _p256Oid = '1.2.840.10045.3.1.7';

  static String encode(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static Uint8List _randomBytes(int length) =>
      Uint8List.fromList(List.generate(length, (_) => _random.nextInt(256)));

  static ASN1Sequence _algorithm() => ASN1Sequence(
    elements: [
      ASN1ObjectIdentifier.fromIdentifierString(_ecOid),
      ASN1ObjectIdentifier.fromIdentifierString(_p256Oid),
    ],
  );

  static Uint8List _clientData(String type, String challenge, String origin) =>
      utf8.encode(
        jsonEncode({
          'type': type,
          'challenge': challenge,
          'origin': origin,
          'crossOrigin': false,
        }),
      );

  // UP + UV + BE + BS. Synced credentials use a zero signature counter.
  static List<int> _authenticatorData(String rpId, int flags) => [
    ...SHA256Digest().process(utf8.encode(rpId)),
    flags,
    0,
    0,
    0,
    0,
  ];

  static ({PasskeyCredential passkey, Map<String, dynamic> response}) create({
    required String rpId,
    required String origin,
    required String challenge,
    required String userHandle,
    required String username,
  }) {
    final seed = _randomBytes(32);
    final random = FortunaRandom()..seed(KeyParameter(seed));
    seed.fillRange(0, seed.length, 0);
    final curve = ECCurve_secp256r1();
    final generator = ECKeyGenerator()
      ..init(ParametersWithRandom(ECKeyGeneratorParameters(curve), random));
    final pair = generator.generateKeyPair();
    final publicPoint = pair.publicKey.Q!.getEncoded(false);
    final scalar = pair.privateKey.d!;
    final scalarBytes = Uint8List.fromList(
      List.generate(
        32,
        (index) => ((scalar >> (8 * (31 - index))) & BigInt.from(255)).toInt(),
      ),
    );
    final sec1 = ASN1Sequence(
      elements: [
        ASN1Integer(BigInt.one),
        ASN1OctetString(octets: scalarBytes),
      ],
    ).encode();
    final pkcs8 = ASN1Sequence(
      elements: [
        ASN1Integer(BigInt.zero),
        _algorithm(),
        ASN1OctetString(octets: sec1),
      ],
    ).encode();
    final privateKey = encode(pkcs8);
    scalarBytes.fillRange(0, scalarBytes.length, 0);
    sec1.fillRange(0, sec1.length, 0);
    pkcs8.fillRange(0, pkcs8.length, 0);

    final id = _randomBytes(32);
    final credentialId = encode(id);
    final spki = ASN1Sequence(
      elements: [
        _algorithm(),
        ASN1BitString(stringValues: publicPoint),
      ],
    ).encode();
    final authData = [
      ..._authenticatorData(rpId, 0x5d),
      ...List<int>.filled(16, 0), // Anonymous AAGUID.
      0, id.length, ...id,
      // COSE EC2 ES256 key map containing the X and Y coordinates.
      0xa5, 1, 2, 3, 0x26, 0x20, 1,
      0x21, 0x58, 32, ...publicPoint.sublist(1, 33),
      0x22, 0x58, 32, ...publicPoint.sublist(33),
    ];
    final attestation = [
      // CBOR {"fmt":"none","attStmt":{},"authData":<bytes>}.
      0xa3, 0x63, ...ascii.encode('fmt'), 0x64, ...ascii.encode('none'),
      0x67, ...ascii.encode('attStmt'), 0xa0,
      0x68, ...ascii.encode('authData'), 0x58, authData.length, ...authData,
    ];
    return (
      passkey: PasskeyCredential(
        credentialId: credentialId,
        rpId: rpId,
        userHandle: userHandle,
        username: username,
        privateKeyPkcs8: privateKey,
        createdAt: DateTime.now().toUtc(),
      ),
      response: {
        'credentialId': credentialId,
        'clientDataJSON': encode(
          _clientData('webauthn.create', challenge, origin),
        ),
        'authenticatorData': encode(authData),
        'attestationObject': encode(attestation),
        'publicKeySpki': encode(spki),
        'publicKeyAlgorithm': -7,
      },
    );
  }

  static Map<String, dynamic> sign({
    required PasskeyCredential passkey,
    required String origin,
    required String challenge,
  }) {
    final pkcs8 = base64Url.decode(
      base64Url.normalize(passkey.privateKeyPkcs8),
    );
    final curve = ECCurve_secp256r1();
    final clientData = _clientData('webauthn.get', challenge, origin);
    final authData = _authenticatorData(passkey.rpId.toLowerCase(), 0x1d);
    try {
      final fields = (ASN1Parser(pkcs8).nextObject() as ASN1Sequence).elements!;
      final algorithm = (fields[1] as ASN1Sequence).elements!;
      if ((fields[0] as ASN1Integer).integer != BigInt.zero ||
          (algorithm[0] as ASN1ObjectIdentifier).objectIdentifierAsString !=
              _ecOid ||
          (algorithm[1] as ASN1ObjectIdentifier).objectIdentifierAsString !=
              _p256Oid) {
        throw const FormatException('invalid_ec_private_key');
      }
      final sec1 = (fields[2] as ASN1OctetString).octets!;
      final keyFields =
          (ASN1Parser(sec1).nextObject() as ASN1Sequence).elements!;
      final bytes = (keyFields[1] as ASN1OctetString).octets!;
      try {
        if ((keyFields[0] as ASN1Integer).integer != BigInt.one ||
            bytes.isEmpty ||
            bytes.length > 32) {
          throw const FormatException('invalid_ec_private_key');
        }
        final scalar = bytes.fold(
          BigInt.zero,
          (value, byte) => (value << 8) | BigInt.from(byte),
        );
        if (scalar <= BigInt.zero || scalar >= curve.n) {
          throw const FormatException('invalid_ec_private_key');
        }
        final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
          ..init(true, PrivateKeyParameter(ECPrivateKey(scalar, curve)));
        final signature = signer.generateSignature(
          Uint8List.fromList([
            ...authData,
            ...SHA256Digest().process(clientData),
          ]),
        ) as ECSignature;
        return {
          'credentialId': passkey.credentialId,
          'clientDataJSON': encode(clientData),
          'authenticatorData': encode(authData),
          'signature': encode(
            ASN1Sequence(
              elements: [ASN1Integer(signature.r), ASN1Integer(signature.s)],
            ).encode(),
          ),
          'userHandle': passkey.userHandle,
        };
      } finally {
        bytes.fillRange(0, bytes.length, 0);
        sec1.fillRange(0, sec1.length, 0);
      }
    } finally {
      pkcs8.fillRange(0, pkcs8.length, 0);
    }
  }
}
