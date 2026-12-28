(function (root) {
  "use strict";

  const ns = (root.AppGate = root.AppGate || {});

  function isIPv4Literal(host) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  }

  function isPrivateIPv4(ip) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return false;
    }
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }

  function isLocalHostname(hostname, settings, activeHost) {
    if (!hostname) return true;
    const h = String(hostname).toLowerCase();
    if (h === "localhost" || h === "::1" || h === "[::1]" || h.endsWith(".local")) {
      return true;
    }
    if (settings) {
      if (settings.host && h === String(settings.host).trim().toLowerCase()) return true;
      if (settings.altHost && h === String(settings.altHost).trim().toLowerCase()) return true;
    }
    if (activeHost && h === String(activeHost).trim().toLowerCase()) return true;
    if (isIPv4Literal(h) && isPrivateIPv4(h)) return true;
    return false;
  }

  function proxyDirective(settings, activeHost) {
    switch (settings.mode) {
      case "http-proxy":
        return `PROXY ${activeHost}:${Number(settings.httpProxyPort) || 3128}`;
      case "helper-http":
        return `PROXY 127.0.0.1:${Number(settings.helperHttpPort) || 8118}`;
      case "helper-socks":
        return `SOCKS5 127.0.0.1:${Number(settings.helperSocksPort) || 1081}`;
      default:
        return "DIRECT";
    }
  }

  function quoteJs(str) {
    return JSON.stringify(String(str || ""));
  }

  // Self-contained ES5 PAC script. Note: IPv4 literal check precedes isInNet()
  // so hostnames never trigger local DNS resolution inside Chromium's PAC VM.
  function buildPacScript(settings, activeHost) {
    const directive = proxyDirective(settings, activeHost);
    if (directive === "DIRECT") {
      return 'function FindProxyForURL(url, host) { return "DIRECT"; }';
    }
    const primary = quoteJs((settings.host || "").trim().toLowerCase());
    const alt = quoteJs((settings.altHost || "").trim().toLowerCase());
    const active = quoteJs((activeHost || "").trim().toLowerCase());
    return [
      "function FindProxyForURL(url, host) {",
      '  var h = (host || "").toLowerCase();',
      '  if (!h || isPlainHostName(h) || h === "localhost" || h === "::1" || h === "[::1]" || dnsDomainIs(h, ".local")) {',
      '    return "DIRECT";',
      "  }",
      `  if (h === ${active} || (${primary} && h === ${primary}) || (${alt} && h === ${alt})) {`,
      '    return "DIRECT";',
      "  }",
      "  if (/^(\\d{1,3}\\.){3}\\d{1,3}$/.test(h)) {",
      '    if (isInNet(h, "127.0.0.0", "255.0.0.0") ||',
      '        isInNet(h, "10.0.0.0", "255.0.0.0") ||',
      '        isInNet(h, "172.16.0.0", "255.240.0.0") ||',
      '        isInNet(h, "192.168.0.0", "255.255.0.0") ||',
      '        isInNet(h, "169.254.0.0", "255.255.0.0")) {',
      '      return "DIRECT";',
      "    }",
      "  }",
      `  return ${quoteJs(directive)};`,
      "}"
    ].join("\n");
  }

  ns.pac = {
    isIPv4Literal,
    isPrivateIPv4,
    isLocalHostname,
    proxyDirective,
    buildPacScript
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
