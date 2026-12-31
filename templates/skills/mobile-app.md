---
name: mobile-app
tags: [mobile, android, ios, apk, ipa, deeplink, intent, cert-pinning, hardcoded-secrets, backend]
---

# Mobile application testing

A mobile app is a client over the same backend your web/API tests hit, plus
its own local attack surface. Confirm the app and its endpoints are in scope
([[bug-bounty-platforms]]) - some programs scope only the APK, some only the
API behind it.

## Static: unpack before you run

- **Android (APK)**: decompile to inspect `AndroidManifest.xml` (exported
  components, permissions, `android:debuggable`, deep-link schemes), and the
  smali/Java for hardcoded secrets, API keys, endpoints, and signing/pinning
  logic.
- **iOS (IPA)**: inspect `Info.plist` (URL schemes, ATS exceptions), the
  binary strings, and embedded config.
- **Hardcoded secrets**: API keys, cloud creds, private endpoints baked into
  the package → treat per [[secrets-exposure]] (classify live vs public,
  prove with a single validity check, never abuse).

## Local attack surface

- **Exported components / deep links**: an exported Android activity/service
  or a `myapp://` deep link that performs a sensitive action or loads an
  attacker-controlled URL/parameter without checks (→ [[open-redirect]],
  [[xss]] in a WebView, auth bypass).
- **Insecure storage**: credentials/tokens in SharedPreferences, plist,
  SQLite, or logs in cleartext - a finding on a shared/rooted device model;
  state the threat model honestly.
- **WebView issues**: `setJavaScriptEnabled` with `addJavascriptInterface`
  exposing native methods to loaded content; file access from WebView.

## Backend is where the money is

Most high-severity mobile findings are really API bugs: proxy the app's
traffic and test the backend with the full web toolkit - [[api-security]]
(IDOR/BOLA), [[auth-session]], [[business-logic-race]]. Certificate pinning
blocks the proxy; bypassing pinning on YOUR OWN test device/account is a
standard testing step, not an attack on others.

## Prove safely

Use your own device and accounts. For hardcoded live keys, one validity check,
no data access. For exported-component/deep-link bugs, demonstrate the effect
with a benign payload. Minimum proof, safe-harbor conduct.

## Reporting

State the surface (static secret / local component / backend API), bind the
evidence (the manifest entry + the request it enables, or the API exchange),
and quote the proof ([[finding-evidence]]). Severity follows real impact and
threat model - a secret requiring a rooted device is lower than a
remotely-exploitable backend IDOR.
