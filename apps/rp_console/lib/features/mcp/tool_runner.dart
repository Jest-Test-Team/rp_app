// Run one MCP tool from the app: a form generated from the tool's input
// schema, then a readable result. Privileged tools only create a request;
// the person approves it in the approval queue (signed with this app's key).

import 'package:flutter/material.dart';

import '../../app/strings.dart';
import '../../core/api/client.dart';
import '../../core/api/models.dart';
import '../../app/metal.dart';
import '../../widgets/common.dart';
import 'allowed_networks.dart';
import 'mcp_page.dart' show OutcomeIcon;

/// Arguments from form text, typed by the schema. Returns an error message
/// key for the first invalid field, or null.
(Map<String, Object?>, String?) toolArgs(Map<String, Object?> schema, Map<String, String> text) {
  final props = asMap(schema['properties']);
  final required = asList(schema['required']).whereType<String>().toSet();
  final out = <String, Object?>{};
  for (final e in props.entries) {
    final p = asMap(e.value);
    final raw = (text[e.key] ?? '').trim();
    if (raw.isEmpty) {
      if (required.contains(e.key)) return (out, e.key);
      continue;
    }
    if (str(p['type']) == 'integer') {
      final n = int.tryParse(raw);
      final min = p['minimum'], max = p['maximum'];
      if (n == null || (min is int && n < min) || (max is int && n > max)) return (out, e.key);
      out[e.key] = n;
    } else {
      out[e.key] = raw;
    }
  }
  return (out, null);
}

class ToolRunnerPage extends StatefulWidget {
  const ToolRunnerPage({super.key, required this.client, required this.tool, this.onRequested});
  final RpClient client;
  final Map<String, Object?> tool;

  /// Called after a privileged request was queued (to refresh the queue).
  final VoidCallback? onRequested;

  @override
  State<ToolRunnerPage> createState() => _ToolRunnerPageState();
}

class _ToolRunnerPageState extends State<ToolRunnerPage> {
  late final Map<String, Object?> schema = asMap(widget.tool['input_schema']);
  late final Map<String, Object?> props = asMap(schema['properties']);
  late final Map<String, TextEditingController> fields = {
    for (final e in props.entries) e.key: TextEditingController(text: asMap(e.value)['default']?.toString() ?? ''),
  };
  final enums = <String, String?>{};
  bool busy = false;
  String? error;
  Map<String, Object?>? result;

  String get name => str(widget.tool['name']);
  bool get privileged => str(widget.tool['tier']) == 'privileged';

  /// Networks this device lets `scan_network` sweep (for the target field).
  List<String> allowedNets = const [];

  @override
  void initState() {
    super.initState();
    // Read-only tools without arguments run straight away.
    if (props.isEmpty && !privileged) WidgetsBinding.instance.addPostFrameCallback((_) => _run());
    if (props.containsKey('target')) _loadAllowed();
  }

  /// Fill the target with the first network the owner allows, so a scan
  /// works without knowing the CIDR (and never starts outside the allowance).
  Future<void> _loadAllowed() async {
    try {
      final nets = allowedScanNetworks(asMap((await widget.client.config())['config']));
      if (!mounted || nets.isEmpty) return;
      setState(() => allowedNets = nets);
      final f = fields['target']!;
      if (f.text.trim().isEmpty || parseCidr4(f.text) == null || !nets.any((n) => _inside(f.text, n))) {
        f.text = scanTargetFor(nets.first);
      }
    } catch (_) {
      // Older device or no access: the field stays as the user types it.
    }
  }

  static bool _inside(String target, String net) {
    final t = parseCidr4(target), n = parseCidr4(net);
    if (t == null || n == null || t.$2 < n.$2) return false;
    final mask = n.$2 == 0 ? 0 : (0xFFFFFFFF << (32 - n.$2)) & 0xFFFFFFFF;
    return (t.$1 & mask) == n.$1;
  }

  @override
  void dispose() {
    for (final c in fields.values) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _run() async {
    final s = S.of(context);
    final text = {for (final e in fields.entries) e.key: enums[e.key] ?? e.value.text};
    final (args, bad) = toolArgs(schema, text);
    if (bad != null) {
      setState(() => error = s('tool.badfield', {'field': s('tool.arg.$bad', {}, bad)}));
      return;
    }
    setState(() {
      busy = true;
      error = null;
    });
    try {
      final r = await widget.client.runTool(name, args);
      if (!mounted) return;
      setState(() => result = r);
      if (privileged) widget.onRequested?.call();
    } catch (e) {
      // Network, TLS or device errors: say so, never just stop the spinner.
      if (mounted) setState(() => error = errorText(s, e));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = S.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(s('tool.name.$name', {}, name))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(s('tool.desc.$name', {}, str(widget.tool['description']))),
          if (privileged)
            Card(
              margin: const EdgeInsets.symmetric(vertical: 12),
              child: ListTile(leading: const Icon(Icons.gpp_maybe_outlined), title: Text(s('tool.privileged.hint'))),
            ),
          const SizedBox(height: 8),
          for (final e in props.entries) _field(context, e.key, asMap(e.value)),
          const SizedBox(height: 12),
          FilledButton.icon(
            key: const Key('tool-run'),
            onPressed: busy ? null : _run,
            icon: busy
                ? const SizedBox.square(dimension: 16, child: CircularProgressIndicator(strokeWidth: 2))
                : Icon(privileged ? Icons.send_outlined : Icons.play_arrow),
            label: Text(privileged ? s('tool.request') : s('tool.run')),
          ),
          if (error != null)
            Card(
              margin: const EdgeInsets.only(top: 12),
              color: Theme.of(context).colorScheme.errorContainer,
              child: ListTile(
                key: const Key('tool-error'),
                leading: const OutcomeIcon('failed'),
                title: Text(s('tool.failed')),
                subtitle: Text(error!),
              ),
            ),
          if (result != null) ...[
            if (!privileged)
              Card(
                margin: const EdgeInsets.only(top: 12),
                child: ListTile(key: const Key('tool-ok'), leading: const OutcomeIcon('ok'), title: Text(s('tool.ok'))),
              ),
            const Divider(height: 32),
            ToolResult(name: name, result: asMap(result!['result']), privileged: privileged),
          ],
        ],
      ),
    );
  }

  Widget _field(BuildContext context, String key, Map<String, Object?> p) {
    final s = S.of(context);
    final label = s('tool.arg.$key', {}, key);
    final options = asList(p['enum']).whereType<String>().toList();
    if (options.isNotEmpty) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: DropdownButtonFormField<String?>(
          key: Key('arg-$key'),
          initialValue: enums[key],
          decoration: InputDecoration(labelText: label),
          items: [
            DropdownMenuItem(value: null, child: Text(s('tool.any'))),
            for (final o in options) DropdownMenuItem(value: o, child: Text(s('tool.enum.$o', {}, o))),
          ],
          onChanged: (v) => setState(() => enums[key] = v),
        ),
      );
    }
    final isInt = str(p['type']) == 'integer';
    final nets = key == 'target' ? allowedNets : const <String>[];
    final hint = nets.isNotEmpty
        ? s('tool.target.allowed', {'nets': nets.join(', ')})
        : isInt && p['minimum'] != null
        ? '${p['minimum']}–${p['maximum']}'
        : str(p['description']);
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TextField(
            key: Key('arg-$key'),
            controller: fields[key],
            keyboardType: isInt ? TextInputType.number : TextInputType.text,
            decoration: InputDecoration(labelText: label, helperText: hint.isEmpty ? null : hint, helperMaxLines: 3),
          ),
          if (nets.length > 1)
            Wrap(
              spacing: 8,
              children: [
                for (final n in nets)
                  ActionChip(
                    key: Key('net-$n'),
                    avatar: const Icon(Icons.lan_outlined, size: 18),
                    label: Text(scanTargetFor(n)),
                    onPressed: () => setState(() => fields[key]!.text = scanTargetFor(n)),
                  ),
              ],
            ),
        ],
      ),
    );
  }
}

/// A tool result in plain words where the shape is known, else formatted JSON.
class ToolResult extends StatelessWidget {
  const ToolResult({super.key, required this.name, required this.result, this.privileged = false});
  final String name;
  final Map<String, Object?> result;
  final bool privileged;

  @override
  Widget build(BuildContext context) {
    final s = S.of(context);
    final t = Theme.of(context).textTheme;
    Widget rows(List<Widget> children) =>
        Column(key: const Key('tool-result'), crossAxisAlignment: CrossAxisAlignment.start, children: children);
    ListTile row(IconData i, String title, [String? sub]) => ListTile(
      dense: true,
      contentPadding: EdgeInsets.zero,
      leading: Icon(i),
      title: Text(title),
      subtitle: sub == null || sub.isEmpty ? null : Text(sub),
    );

    if (privileged) {
      return rows([
        row(Icons.hourglass_top, s('tool.requested'), s('tool.requested.body', {'id': str(result['id'])})),
      ]);
    }
    // ARP table / scan answers: every neighbour with all it is known by.
    if (result['neighbors'] is List || result['hosts'] is List) {
      final scan = result['hosts'] is List;
      final list = asList(result[scan ? 'hosts' : 'neighbors']).map(asMap).toList()
        ..sort((a, b) {
          final r = (str(b['state']) == 'reachable' ? 1 : 0) - (str(a['state']) == 'reachable' ? 1 : 0);
          return r != 0 ? r : _ipKey(str(a['ip'])).compareTo(_ipKey(str(b['ip'])));
        });
      final up = list.where((n) => str(n['state']) == 'reachable').length;
      return rows([
        Text(
          scan
              ? s('tool.scan.count', {'n': list.length, 'net': str(result['target'])})
              : s('tool.arp.count', {'n': list.length, 'up': up}),
          style: t.titleSmall,
        ),
        if (list.isEmpty) Text(s(scan ? 'tool.scan.none' : 'tool.arp.none')),
        for (final (i, n) in list.indexed)
          Forge(
            delay: i,
            child: _DetailCard(
              key: Key('neighbor-${str(n['ip'])}'),
              icon: str(n['state']) == 'reachable' ? Icons.lan : Icons.portable_wifi_off,
              hot: str(n['state']) == 'reachable',
              title: str(n['ip'], '?'),
              facts: [
                (s('tool.f.mac'), str(n['mac'])),
                (s('tool.f.iface'), str(n['iface'])),
                (s('tool.f.state'), s('tool.state.${str(n['state'])}', {}, str(n['state']))),
              ],
            ),
          ),
      ]);
    }
    // USB: what each device is, who made it, its IDs, speed and port.
    if (name == 'inspect_usb' ||
        (result['devices'] is List && asList(result['devices']).any((d) => asMap(d).containsKey('vendor_id')))) {
      final list = asList(result['devices']).map(asMap).toList();
      return rows([
        Text(s('tool.devices.count', {'n': list.length}), style: t.titleSmall),
        for (final (i, d) in list.indexed)
          Forge(
            delay: i,
            child: Builder(
              builder: (context) {
                final vid = str(d['vendor_id']), pid = str(d['product_id']);
                final known = usbKnown(vid, pid);
                final title = str(d['product'], known?.$1 ?? s('tool.usb.unnamed'));
                return _DetailCard(
                  key: Key('usb-${str(d['bus_path'])}'),
                  icon: known?.$2 ?? Icons.usb,
                  hot: known?.$3 ?? false,
                  title: title,
                  badge: known != null && known.$1 != title ? known.$1 : null,
                  facts: [
                    (s('tool.f.maker'), str(d['manufacturer'])),
                    (s('tool.f.ids'), vid.isEmpty ? '' : '$vid:$pid'),
                    (s('tool.f.speed'), str(d['speed_mbps']).isEmpty ? '' : '${str(d['speed_mbps'])} Mbit/s'),
                    (s('tool.f.port'), str(d['bus_path'])),
                  ],
                );
              },
            ),
          ),
      ]);
    }
    if (result['devices'] is List) {
      final devices = asList(result['devices']).map(asMap).toList();
      return rows([
        Text(s('tool.devices.count', {'n': devices.length}), style: t.titleSmall),
        for (final d in devices)
          row(
            flag(d['new']) ? Icons.fiber_new_outlined : Icons.devices_other,
            str(d['hostname'], str(d['ip'])),
            [str(d['ip']), str(d['mac']), str(d['iface'])].where((x) => x.isNotEmpty).join(' · '),
          ),
      ]);
    }
    if (result['events'] is List) {
      final ev = asList(result['events']).map(asMap).toList();
      return rows([
        Text(s('tool.events.count', {'n': ev.length}), style: t.titleSmall),
        for (final e in ev)
          row(
            str(e['action']) == 'blocked' ? Icons.block : Icons.help_outline,
            str(e['qname']),
            '${str(e['client'])} · ${s('tool.enum.${str(e['action'])}', {}, str(e['action']))} · ${str(e['reason'])}',
          ),
      ]);
    }
    if (result['actions'] is List) {
      final a = asList(result['actions']).map(asMap).toList();
      return rows([
        if (a.isEmpty) Text(s('mcp.none')),
        for (final x in a)
          row(Icons.gpp_maybe_outlined, str(x['summary']), '${str(x['status'])} · ${str(x['principal'])}'),
      ]);
    }
    if (result.containsKey('mem_total_kb') || result.containsKey('load')) {
      String mb(Object? kb) => kb is num ? '${(kb / 1024).round()} MB' : '-';
      final load = asList(result['load']).whereType<num>().map((n) => n.toStringAsFixed(2)).join(' · ');
      return rows([
        row(Icons.speed, s('health.cpu'), load.isEmpty ? '-' : load),
        row(Icons.memory, s('health.mem'), '${mb(result['mem_available_kb'])} / ${mb(result['mem_total_kb'])}'),
        row(
          Icons.thermostat,
          s('health.temp'),
          result['temperature_c'] == null ? '-' : '${result['temperature_c']} °C',
        ),
        row(
          Icons.storage,
          s('health.disk'),
          result['disk_used_percent'] == null ? '-' : '${result['disk_used_percent']} %',
        ),
        for (final a in asList(result['alerts']).map(asMap))
          row(Icons.warning_amber, s('health.alert.${str(a['kind'])}', {}, str(a['kind'])), str(a['detail'])),
      ]);
    }
    // Unknown shape: the simple facts only, never the raw document.
    String plain(Object? v) => switch (v) {
      final bool b => s(b ? 'common.yes' : 'common.no'),
      final num n => '$n',
      final String t => t,
      final List<Object?> l => s('tool.items', {'n': l.length}),
      _ => '',
    };
    String label(String k) => s('tool.field.$k', {}, k.replaceAll('_', ' '));
    final facts = [
      for (final e in result.entries)
        if (e.value is! List && plain(e.value).isNotEmpty) (label(e.key), plain(e.value)),
    ];
    final lists = [
      for (final e in result.entries)
        if (e.value is List) (e.key, asList(e.value)),
    ];
    return rows([
      if (facts.isEmpty && lists.isEmpty) Text(s('tool.ok')),
      for (final (k, v) in facts.take(12)) row(Icons.info_outline, k, v),
      for (final (k, items) in lists) ...[
        Text('${label(k)} · ${s('tool.items', {'n': items.length})}', style: t.titleSmall),
        for (final (i, item) in items.take(50).indexed)
          if (item is Map)
            Forge(
              delay: i,
              child: _DetailCard(
                icon: Icons.label_important_outline,
                title: plain(asMap(item).values.firstWhere((v) => plain(v).isNotEmpty, orElse: () => '#${i + 1}')),
                facts: [
                  for (final e in asMap(item).entries.skip(1))
                    if (plain(e.value).isNotEmpty) (label(e.key), plain(e.value)),
                ],
              ),
            )
          else
            row(Icons.chevron_right, plain(item)),
      ],
    ]);
  }
}

int _ipKey(String ip) {
  final p = ip.split('.').map(int.tryParse).toList();
  if (p.length != 4 || p.contains(null)) return 1 << 40;
  return p.fold<int>(0, (a, o) => (a << 8) | o!);
}

/// Names for USB IDs worth recognising: (what it is, icon, highlight).
/// ESP32 boards show up as their USB-serial bridge (WROOM DevKits) or as
/// Espressif's own USB (ESP32-S3).
(String, IconData, bool)? usbKnown(String vid, String pid) {
  final v = vid.toLowerCase(), p = pid.toLowerCase();
  return switch ((v, p)) {
    ('303a', _) => ('ESP32-S3 board (native USB)', Icons.developer_board, true),
    ('1a86', '55d4') => ('ESP32 WROOM board (CH9102 USB-serial)', Icons.developer_board, true),
    ('1a86', '7523') => ('ESP32 WROOM board (CH340 USB-serial)', Icons.developer_board, true),
    ('10c4', 'ea60') => ('ESP32 board (CP210x USB-serial)', Icons.developer_board, true),
    ('1d6b', _) => ('Linux USB root hub', Icons.hub_outlined, false),
    ('0424', 'ec00') => ('Raspberry Pi Ethernet adapter', Icons.settings_ethernet, false),
    ('0424', _) => ('Raspberry Pi USB hub', Icons.hub_outlined, false),
    ('2109', _) => ('VIA USB hub', Icons.hub_outlined, false),
    ('0bda', _) => ('Realtek network / Wi-Fi adapter', Icons.wifi, false),
    ('148f', _) => ('Ralink / MediaTek Wi-Fi adapter', Icons.wifi, false),
    ('0e8d', _) => ('MediaTek Wi-Fi adapter', Icons.wifi, false),
    _ => null,
  };
}

/// One item with every known fact, laid out as label: value pairs.
class _DetailCard extends StatelessWidget {
  const _DetailCard({
    super.key,
    required this.icon,
    required this.title,
    required this.facts,
    this.hot = false,
    this.badge,
  });
  final IconData icon;
  final String title;
  final List<(String, String)> facts;
  final bool hot;
  final String? badge;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final shown = facts.where((f) => f.$2.isNotEmpty).toList();
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 4),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            hot ? Pulse(child: Icon(icon, color: Metal.flame)) : Icon(icon, color: Metal.steel),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(title, style: t.titleSmall),
                  if (badge != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Text(badge!, style: t.bodySmall?.copyWith(color: Metal.flame)),
                    ),
                  const SizedBox(height: 4),
                  for (final (k, v) in shown)
                    Padding(
                      padding: const EdgeInsets.only(top: 2),
                      child: Text.rich(
                        TextSpan(
                          children: [
                            TextSpan(
                              text: '$k  ',
                              style: t.bodySmall?.copyWith(color: Metal.steel),
                            ),
                            TextSpan(text: v, style: t.bodyMedium),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
