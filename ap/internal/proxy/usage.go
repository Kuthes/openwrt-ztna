package proxy

import (
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// UsageRecord reports cumulative RX/TX bytes for one (client IP, application) pair.
type UsageRecord struct {
	ClientIP string `json:"client_ip"`
	AppName  string `json:"app_name"`
	RXBytes  uint64 `json:"rx_bytes"`
	TXBytes  uint64 `json:"tx_bytes"`
}

type usageKey struct {
	clientIP string
	appName  string
}

type usageTotals struct {
	rx uint64
	tx uint64
}

// UsageTracker stores thread-safe cumulative per-client, per-app byte counts.
type UsageTracker struct {
	mu      sync.Mutex
	entries map[usageKey]*usageTotals
}

// DefaultUsageTracker is shared by SOCKS5 and HTTP CONNECT relays in appgated.
var DefaultUsageTracker = NewUsageTracker()

// NewUsageTracker creates an empty UsageTracker.
func NewUsageTracker() *UsageTracker {
	return &UsageTracker{
		entries: make(map[usageKey]*usageTotals),
	}
}

// Record adds rxBytes (upstream -> client) and txBytes (client -> upstream).
func (u *UsageTracker) Record(clientIP, host string, rxBytes, txBytes uint64) {
	if u == nil || (rxBytes == 0 && txBytes == 0) {
		return
	}
	ip := stripHostPort(clientIP)
	if ip == "" {
		return
	}
	app := NormalizeAppName(host)
	if app == "" {
		app = "Direct Proxy"
	}
	key := usageKey{clientIP: ip, appName: app}

	u.mu.Lock()
	defer u.mu.Unlock()
	cur, ok := u.entries[key]
	if !ok {
		cur = &usageTotals{}
		u.entries[key] = cur
	}
	cur.rx += rxBytes
	cur.tx += txBytes
}

// Snapshot returns all tracked usage records sorted by total bytes descending.
func (u *UsageTracker) Snapshot() []UsageRecord {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	out := make([]UsageRecord, 0, len(u.entries))
	for k, v := range u.entries {
		out = append(out, UsageRecord{
			ClientIP: k.clientIP,
			AppName:  k.appName,
			RXBytes:  v.rx,
			TXBytes:  v.tx,
		})
	}
	u.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		ti := out[i].RXBytes + out[i].TXBytes
		tj := out[j].RXBytes + out[j].TXBytes
		if ti != tj {
			return ti > tj
		}
		if out[i].ClientIP != out[j].ClientIP {
			return out[i].ClientIP < out[j].ClientIP
		}
		return out[i].AppName < out[j].AppName
	})
	return out
}

// HandleUsage serves GET /api/v1/usage with current proxy byte counters.
func (u *UsageTracker) HandleUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    true,
		"usage": u.Snapshot(),
	})
}

func stripHostPort(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// NormalizeAppName maps hostnames to readable application names or root domains.
func NormalizeAppName(host string) string {
	h := strings.ToLower(strings.TrimSpace(stripHostPort(host)))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	patterns := []struct {
		suffix string
		label  string
	}{
		{"youtube.com", "YouTube"},
		{"googlevideo.com", "YouTube"},
		{"ytimg.com", "YouTube"},
		{"youtu.be", "YouTube"},
		{"whatsapp.net", "WhatsApp"},
		{"whatsapp.com", "WhatsApp"},
		{"instagram.com", "Instagram"},
		{"cdninstagram.com", "Instagram"},
		{"facebook.com", "Facebook"},
		{"fbcdn.net", "Facebook"},
		{"github.com", "GitHub"},
		{"githubusercontent.com", "GitHub"},
		{"netflix.com", "Netflix"},
		{"nflxvideo.net", "Netflix"},
		{"tiktok.com", "TikTok"},
		{"tiktokcdn.com", "TikTok"},
		{"zoom.us", "Zoom"},
		{"teams.microsoft.com", "Microsoft Teams"},
		{"slack.com", "Slack"},
		{"discord.com", "Discord"},
		{"discordapp.com", "Discord"},
		{"openai.com", "OpenAI / ChatGPT"},
		{"chatgpt.com", "OpenAI / ChatGPT"},
		{"steampowered.com", "Steam"},
		{"steamstatic.com", "Steam"},
		{"googleapis.com", "Google"},
		{"gstatic.com", "Google"},
		{"google.com", "Google"},
	}
	for _, p := range patterns {
		if h == p.suffix || strings.HasSuffix(h, "."+p.suffix) {
			return p.label
		}
	}
	parts := strings.Split(h, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return h
}
