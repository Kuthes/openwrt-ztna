// AppGate Community PoC - Firefox profile preferences.
//
// Copy this file to your Firefox profile directory as `user.js` (or set the
// same keys in about:config), then restart Firefox.
// The AP already rejects QUIC (UDP 80/443), but these prefs avoid initial
// HTTP/3 attempts, disable DoH so DNS stays on the AP resolver, and stop
// speculative preconnections that bypass webRequest in Grant mode.

// QUIC/HTTP3 off: Grant API and proxy are TCP-only.
user_pref("network.http.http3.enable", false);
user_pref("network.http.altsvc.enabled", false);

// Disable speculative connections / DNS prefetch (bypass webRequest).
user_pref("network.preconnect.max_connections", 0);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.predictor.enabled", false);
user_pref("network.http.speculative-parallel-limit", 0);
user_pref("browser.urlbar.speculativeConnect.enabled", false);

// Keep DNS on the AP resolver (no DoH) and use IPv4 for 4-tuple/5-tuple grants.
user_pref("network.trr.mode", 5);
user_pref("network.dns.disableIPv6", true);
