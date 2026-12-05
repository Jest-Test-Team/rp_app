import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import '../features/devices/home.dart';
import '../features/devices/vpn_gate.dart';
import 'app_state.dart';
import 'metal.dart';
import 'strings.dart';

class RpApp extends StatelessWidget {
  const RpApp({super.key, required this.state, this.locale});
  final AppState state;
  final Locale? locale;

  @override
  Widget build(BuildContext context) {
    final theme = metalTheme();
    return ListenableBuilder(
      listenable: state,
      builder: (context, _) => MaterialApp(
        title: 'extreme-metal-level safeguard',
        debugShowCheckedModeBanner: false,
        theme: theme,
        darkTheme: theme,
        themeMode: ThemeMode.dark,
        builder: (context, child) => MetalBackdrop(child: child ?? const SizedBox()),
        // An explicit locale (tests) wins; otherwise the user's choice, else the system's.
        locale: locale ?? state.locale,
        supportedLocales: supportedLocales,
        localizationsDelegates: const [
          GlobalMaterialLocalizations.delegate,
          GlobalWidgetsLocalizations.delegate,
          GlobalCupertinoLocalizations.delegate,
        ],
        home: VpnGate(
          vpn: state.services.vpn,
          child: HomeScreen(app: state),
        ),
      ),
    );
  }
}
