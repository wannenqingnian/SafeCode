import 'dart:convert';

import 'package:flutter/material.dart';

import '../../core/l10n/app_strings.dart';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:webview_flutter/webview_flutter.dart';

import '../../core/crypto/totp_engine.dart';
import '../../core/state/vault_providers.dart';
import '../../core/vault/vault_models.dart';

String? credentialFillOrigin(String rawUrl, Iterable<String> savedUrls) {
  final page = Uri.tryParse(rawUrl);
  if (page == null ||
      page.scheme != 'https' ||
      page.host.isEmpty ||
      page.userInfo.isNotEmpty) {
    return null;
  }
  for (final value in savedUrls) {
    final raw = value.trim();
    if (raw.isEmpty) continue;
    final saved = Uri.tryParse(raw.contains('://') ? raw : 'https://$raw');
    if (saved != null &&
        saved.scheme == 'https' &&
        saved.host.isNotEmpty &&
        saved.userInfo.isEmpty &&
        saved.origin == page.origin) {
      return page.origin;
    }
  }
  return null;
}

/// SafeCode 内置 WebView 浏览器：
/// 支持网页浏览、地址栏导航，以及一键将当前关联条目（或保险库匹配条目）的账号密码安全填入网页登录框。
class InAppBrowserScreen extends ConsumerStatefulWidget {
  const InAppBrowserScreen({
    super.key,
    required this.initialUrl,
    this.linkedItem,
  });

  final String initialUrl;
  final VaultItem? linkedItem;

  @override
  ConsumerState<InAppBrowserScreen> createState() => _InAppBrowserScreenState();
}

class _InAppBrowserScreenState extends ConsumerState<InAppBrowserScreen> {
  late final WebViewController _controller;
  late final TextEditingController _urlController;
  int _progress = 0;
  String _currentUrl = '';

  static String _normalizeUrl(String raw) {
    final s = raw.trim();
    if (s.isEmpty) return 'https://www.bing.com';
    if (s.startsWith('http://') || s.startsWith('https://')) return s;
    return 'https://$s';
  }

  @override
  void initState() {
    super.initState();
    _currentUrl = _normalizeUrl(widget.initialUrl);
    _urlController = TextEditingController(text: _currentUrl);
    _controller = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..setNavigationDelegate(
        NavigationDelegate(
          onProgress: (p) {
            if (mounted) setState(() => _progress = p);
          },
          onPageStarted: (url) {
            if (mounted) {
              setState(() {
                _currentUrl = url;
                _urlController.text = url;
              });
            }
          },
          onPageFinished: (url) {
            if (mounted) {
              setState(() {
                _currentUrl = url;
                _urlController.text = url;
                _progress = 100;
              });
            }
          },
        ),
      )
      ..loadRequest(Uri.parse(_currentUrl));
  }

  @override
  void dispose() {
    _urlController.dispose();
    super.dispose();
  }

  Future<void> _fillCredentialsIntoPage(VaultItem selection) async {
    final page = await _controller.currentUrl();
    if (!mounted) return;
    final session = ref.read(vaultSessionProvider);
    final item = ref.read(vaultRepositoryProvider).getItemById(selection.id);
    final origin = item == null
        ? null
        : credentialFillOrigin(page ?? '', item.payload.urls);
    if (session.status != VaultAuthStatus.unlocked ||
        item == null ||
        item.isDeleted ||
        item.payload.isArchived ||
        !item.payload.allowAutofill ||
        origin == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(ui(context, "网页与条目网址不匹配，或该条目不可自动填充"))),
      );
      return;
    }
    final username = item.payload.username.isNotEmpty
        ? item.payload.username
        : item.payload.email;
    final password = item.payload.password;
    final uJson = jsonEncode(username);
    final pJson = jsonEncode(password);

    final js =
        '''
(function() {
  if (window.location.origin !== ${jsonEncode(origin)}) return 0;
  function setNativeValue(el, val) {
    if (!el || !val) return false;
    var setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    if (setter) setter.call(el, val); else el.value = val;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  }
  var inputs = Array.from(document.querySelectorAll('input')).filter(function(el) {
    var r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && !el.disabled && !el.readOnly;
  });
  var pwdInput = inputs.find(function(el) { return el.type === 'password'; });
  var userInput = inputs.find(function(el) {
    var t = (el.type || '').toLowerCase();
    var n = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.autocomplete || '')).toLowerCase();
    return t === 'email' || (t === 'text' && /user|mail|login|account|phone|tel/.test(n));
  });
  if (!userInput && pwdInput) {
    var idx = inputs.indexOf(pwdInput);
    for (var i = idx - 1; i >= 0; i--) {
      var t = (inputs[i].type || 'text').toLowerCase();
      if (t === 'text' || t === 'email' || t === 'tel') { userInput = inputs[i]; break; }
    }
  }
  var filled = 0;
  if (setNativeValue(userInput, $uJson)) filled++;
  if (setNativeValue(pwdInput, $pJson)) filled++;
  return filled;
})();
''';

    try {
      final filled = await _controller.runJavaScriptReturningResult(js);
      if (!mounted) return;
      if (filled.toString() == '0') {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "页面已跳转或没有可填充的输入框"))));
        return;
      }
      // 若开启自动复制动态口令且条目含 2FA，同时复制 2FA 验证码
      if (ref.read(appThemeProvider).autofillCopyTotp &&
          item.payload.totpUri.isNotEmpty) {
        final cfg = TotpConfig.tryParse(item.payload.totpUri);
        if (cfg != null) {
          final code = await TotpEngine.generateCode(cfg);
          await ref.read(androidSecurityProvider).copySensitive(code);
        }
      }
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              ui(context, "已尝试向网页填入「{0}」的凭据", [item.payload.title]),
            ),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text(ui(context, "自动填入失败：{0}", [e]))));
      }
    }
  }

  Future<void> _pickAndFill() async {
    if (widget.linkedItem != null) {
      await _fillCredentialsIntoPage(widget.linkedItem!);
      return;
    }
    final page = await _controller.currentUrl();
    if (!mounted) return;
    final items = ref
        .read(vaultSessionProvider)
        .items
        .where(
          (i) =>
              !i.isDeleted &&
              !i.payload.isArchived &&
              i.payload.allowAutofill &&
              credentialFillOrigin(page ?? '', i.payload.urls) != null,
        )
        .toList();
    if (items.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text(ui(context, "当前网站没有可自动填充的条目"))));
      return;
    }
    final chosen = await showModalBottomSheet<VaultItem>(
      context: context,
      showDragHandle: true,
      builder: (ctx) => SafeArea(
        child: ListView.builder(
          shrinkWrap: true,
          itemCount: items.length,
          itemBuilder: (_, i) {
            final item = items[i];
            return ListTile(
              leading: Icon(item.type.icon),
              title: Text(item.payload.title),
              subtitle: Text(item.payload.username),
              onTap: () => Navigator.of(ctx).pop(item),
            );
          },
        ),
      ),
    );
    if (chosen != null && mounted) {
      await _fillCredentialsIntoPage(chosen);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: TextField(
          controller: _urlController,
          keyboardType: TextInputType.url,
          textInputAction: TextInputAction.go,
          style: const TextStyle(fontSize: 14),
          decoration: InputDecoration(
            hintText: ui(context, "输入网址..."),
            border: InputBorder.none,
            isDense: true,
          ),
          onSubmitted: (v) =>
              _controller.loadRequest(Uri.parse(_normalizeUrl(v))),
        ),
        actions: [
          IconButton(
            tooltip: ui(context, "填入账号密码"),
            icon: const Icon(Icons.key_rounded),
            onPressed: _pickAndFill,
          ),
          IconButton(
            tooltip: ui(context, "刷新"),
            icon: const Icon(Icons.refresh_rounded),
            onPressed: () => _controller.reload(),
          ),
        ],
      ),
      body: Column(
        children: [
          if (_progress > 0 && _progress < 100)
            LinearProgressIndicator(value: _progress / 100.0, minHeight: 2),
          Expanded(child: WebViewWidget(controller: _controller)),
        ],
      ),
      bottomNavigationBar: BottomAppBar(
        height: 52,
        padding: EdgeInsets.zero,
        child: Row(
          mainAxisAlignment: MainAxisAlignment.spaceEvenly,
          children: [
            IconButton(
              tooltip: ui(context, "后退"),
              icon: const Icon(Icons.arrow_back_ios_new_rounded, size: 18),
              onPressed: () async {
                if (await _controller.canGoBack()) {
                  await _controller.goBack();
                }
              },
            ),
            IconButton(
              tooltip: ui(context, "前进"),
              icon: const Icon(Icons.arrow_forward_ios_rounded, size: 18),
              onPressed: () async {
                if (await _controller.canGoForward()) {
                  await _controller.goForward();
                }
              },
            ),
            FilledButton.tonalIcon(
              onPressed: _pickAndFill,
              icon: const Icon(Icons.bolt_rounded, size: 18),
              label: Text(ui(context, "自动填入")),
            ),
          ],
        ),
      ),
    );
  }
}
