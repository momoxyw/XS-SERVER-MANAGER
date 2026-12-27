package nodes

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/core"
)

// RenderAll 根据 state.json 重新生成 Xray 与 sing-box 运行配置，并在渲染后联动同步/重启核心
func RenderAll(s *config.State) error {
	if s != nil {
		s.Normalize()
	}
	if err := os.MkdirAll(config.RuntimeDir, 0o755); err != nil {
		return err
	}
	xrayCfgPath := filepath.Join(config.RuntimeDir, "xray.json")
	if err := renderXray(s); err != nil {
		return err
	}
	if err := core.SyncAndRestartXray(xrayCfgPath); err != nil {
		fmt.Printf("[警告] 同步并重启 xray 失败: %v\n", err)
	}

	singboxCfgPath := filepath.Join(config.RuntimeDir, "singbox.json")
	if err := renderSingBox(s); err != nil {
		return err
	}
	if err := core.SyncAndRestartSingBox(singboxCfgPath); err != nil {
		fmt.Printf("[警告] 同步并重启 sing-box 失败: %v\n", err)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func normalizeProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "shdowsocks", "shadowscoks", "ss":
		return "shadowsocks"
	default:
		return p
	}
}

func normalizePath(transport, p string) string {
	p = strings.TrimSpace(p)
	if transport == "grpc" {
		p = strings.Trim(p, "/")
		if p == "" {
			return "grpc"
		}
		return p
	}
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func resolveListenAddr(n config.Node, defaultDirect string) string {
	if strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") {
		return "127.0.0.1"
	}
	return firstNonEmpty(n.Listen, defaultDirect)
}

func ensureSSMethodAndKey(method, password string) (string, string) {
	m := strings.TrimSpace(method)
	if m == "" {
		m = config.DefaultSSMethod
	}
	pw := strings.TrimSpace(password)
	if strings.HasPrefix(m, "2022-") {
		raw, err := base64.StdEncoding.DecodeString(pw)
		needLen := 32
		if strings.Contains(m, "128") {
			needLen = 16
		}
		if err != nil || len(raw) != needLen {
			buf := make([]byte, needLen)
			if _, rerr := rand.Read(buf); rerr == nil {
				pw = base64.StdEncoding.EncodeToString(buf)
			}
		}
	}
	return m, pw
}

func renderXray(s *config.State) error {
	inbounds := []map[string]any{}
	if s == nil {
		return writeJSON(filepath.Join(config.RuntimeDir, "xray.json"), map[string]any{
			"log":       map[string]any{"loglevel": "warning"},
			"inbounds":  inbounds,
			"outbounds": []map[string]any{{"protocol": "freedom", "tag": "direct"}},
		})
	}

	for _, n := range s.Nodes {
		if !n.Enabled || strings.TrimSpace(n.Core) != "xray" || n.Port <= 0 {
			continue
		}
		proto := normalizeProto(n.Protocol)
		if proto == "hysteria2" {
			continue
		}

		listen := resolveListenAddr(n, "127.0.0.1")
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		sec := strings.ToLower(firstNonEmpty(n.Security, n.TLSType))
		normPath := normalizePath(transport, n.Path)

		inb := map[string]any{
			"tag":      n.ID,
			"listen":   listen,
			"port":     n.Port,
			"protocol": proto,
		}

		switch proto {
		case "vless":
    flow := strings.TrimSpace(n.Flow)
    if sec == "reality" && transport == "xhttp" {
        flow = ""
    } else if sec == "reality" && flow == "" {
        flow = "xtls-rprx-vision"
    }
    client := map[string]any{"id": n.UUID}
    if flow != "" {
        client["flow"] = flow
    }
    inb["settings"] = map[string]any{
        "clients":    []map[string]any{client},
        "decryption": "none",
    }
		case "vmess":
			inb["settings"] = map[string]any{
				"clients": []map[string]any{{"id": n.UUID}},
			}
		case "trojan":
			inb["settings"] = map[string]any{
				"clients": []map[string]any{{"password": n.Password}},
			}
		case "shadowsocks":
			method, pw := ensureSSMethodAndKey(n.Method, n.Password)
			inb["settings"] = map[string]any{
				"method":   method,
				"password": pw,
				"network":  "tcp,udp",
			}
		}

		// 传输层与安全层
		if proto == "vless" && sec == "reality" {
			netType := firstNonEmpty(transport, "tcp")
			dest := firstNonEmpty(n.RealityDest, "www.microsoft.com:443")
			sni := firstNonEmpty(n.RealityServerName, n.SNI, "www.microsoft.com")
			shortIDs := []string{""}
			if sid := strings.TrimSpace(n.RealityShortID); sid != "" {
				shortIDs = append(shortIDs, sid)
			}
			stream := map[string]any{
				"network":  netType,
				"security": "reality",
				"realitySettings": map[string]any{
					"show":        false,
					"dest":        dest,
					"xver":        0,
					"serverNames": []string{sni},
					"privateKey":  strings.TrimSpace(n.RealityPrivateKey),
					"shortIds":    shortIDs,
				},
			}
			if netType == "xhttp" {
				mode := firstNonEmpty(n.XHTTPMode, "auto")
				stream["xhttpSettings"] = map[string]any{
					"path": normPath,
					"mode": mode,
				}
			}
			inb["streamSettings"] = stream
		} else {
			switch transport {
			case "xhttp":
				mode := firstNonEmpty(n.XHTTPMode, "auto")
				inb["streamSettings"] = map[string]any{
					"network":       "xhttp",
					"xhttpSettings": map[string]any{"path": normPath, "mode": mode},
				}
			case "grpc":
				inb["streamSettings"] = map[string]any{
					"network":      "grpc",
					"grpcSettings": map[string]any{"serviceName": normPath},
				}
			case "ws":
				inb["streamSettings"] = map[string]any{
					"network":    "ws",
					"wsSettings": map[string]any{"path": normPath},
				}
			}
		}
		inbounds = append(inbounds, inb)
	}

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": []map[string]any{{"protocol": "freedom", "tag": "direct"}},
	}
	return writeJSON(filepath.Join(config.RuntimeDir, "xray.json"), cfg)
}

func renderSingBox(s *config.State) error {
	inbounds := []map[string]any{}
	providers := []map[string]any{}
	seenProviders := make(map[string]struct{})

	if s == nil {
		return writeJSON(filepath.Join(config.RuntimeDir, "singbox.json"), map[string]any{
			"log":       map[string]any{"level": "warn"},
			"inbounds":  inbounds,
			"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
		})
	}

	for _, n := range s.Nodes {
		if !n.Enabled || strings.TrimSpace(n.Core) != "sing-box" || n.Port <= 0 {
			continue
		}
		listen := resolveListenAddr(n, "::")
		proto := normalizeProto(n.Protocol)
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		normPath := normalizePath(transport, n.Path)

		inb := map[string]any{
			"type":        proto,
			"tag":         n.ID,
			"listen":      listen,
			"listen_port": n.Port,
		}
		switch proto {
		case "hysteria2":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg, prov := tlsBlockWithProvider(s, n, seenProviders); tlsCfg != nil {
				inb["tls"] = tlsCfg
				if prov != nil {
					providers = append(providers, prov)
				}
			}
		case "tuic":
			inb["users"] = []map[string]any{{"uuid": n.UUID, "password": n.Password}}
			inb["congestion_control"] = "bbr"
			if tlsCfg, prov := tlsBlockWithProvider(s, n, seenProviders); tlsCfg != nil {
				inb["tls"] = tlsCfg
				if prov != nil {
					providers = append(providers, prov)
				}
			}
		case "anytls":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg, prov := tlsBlockWithProvider(s, n, seenProviders); tlsCfg != nil {
				inb["tls"] = tlsCfg
				if prov != nil {
					providers = append(providers, prov)
				}
			}
		case "trojan":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg, prov := tlsBlockWithProvider(s, n, seenProviders); tlsCfg != nil {
				inb["tls"] = tlsCfg
				if prov != nil {
					providers = append(providers, prov)
				}
			}
		case "shadowsocks":
			method, pw := ensureSSMethodAndKey(n.Method, n.Password)
			inb["method"] = method
			inb["password"] = pw
		}

		// CDN 模式下补齐 sing-box 传输层路径（仅对支持反代透传的协议生效）
		if strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") && (proto == "vless" || proto == "vmess" || proto == "trojan") {
			switch transport {
			case "ws":
				inb["transport"] = map[string]any{
					"type": "ws",
					"path": normPath,
				}
			case "grpc":
				inb["transport"] = map[string]any{
					"type":         "grpc",
					"service_name": normPath,
				}
			}
		}

		inbounds = append(inbounds, inb)
	}

	cfg := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  inbounds,
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
	}
	if len(providers) > 0 {
		cfg["certificate_providers"] = providers
	}
	return writeJSON(filepath.Join(config.RuntimeDir, "singbox.json"), cfg)
}

func sanitizeProviderTag(domain string) string {
	var b strings.Builder
	b.WriteString("acme_")
	for _, r := range strings.ToLower(strings.TrimSpace(domain)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

func tlsBlockWithProvider(s *config.State, n config.Node, seenProviders map[string]struct{}) (map[string]any, map[string]any) {
	var globalEmail, globalToken, globalDomain string
	if s != nil {
		globalEmail = s.Settings.ACMEEmail
		globalToken = s.Settings.CFAPIToken
		globalDomain = s.Settings.Domain
	}

	isDirect := strings.EqualFold(strings.TrimSpace(n.Mode), "direct")
	acmeDomain := strings.TrimSpace(n.ACMEDomain)
	domain := acmeDomain
	if domain == "" {
		if isDirect && n.ACMEEnabled {
			domain = firstNonEmpty(n.SNI, n.Domain)
		} else {
			domain = firstNonEmpty(n.SNI, n.Domain, globalDomain)
		}
	}
	email := firstNonEmpty(n.ACMEEmail, globalEmail)

	token := strings.TrimSpace(n.CFAPIToken)
	if token == "" && s != nil {
		token = s.LookupCFToken(domain)
	}
	if token == "" {
		token = strings.TrimSpace(globalToken)
	}
	if token != "" && s != nil && acmeDomain != "" {
		s.RememberCFToken(acmeDomain, token)
	}

	if n.ACMEEnabled && domain != "" && token != "" {
		tag := sanitizeProviderTag(domain)
		tlsCfg := map[string]any{
			"enabled":             true,
			"server_name":         domain,
			"certificate_provider": tag,
		}
		if _, exists := seenProviders[tag]; exists {
			return tlsCfg, nil
		}
		seenProviders[tag] = struct{}{}

		prov := map[string]any{
			"type":   "acme",
			"tag":    tag,
			"domain": []string{domain},
			"dns01_challenge": map[string]any{
				"provider":  "cloudflare",
				"api_token": token,
			},
		}
		if email != "" {
			prov["email"] = email
		}
		return tlsCfg, prov
	}

	certFile := strings.TrimSpace(n.CertFile)
	keyFile := strings.TrimSpace(n.KeyFile)
	if certFile == "" || keyFile == "" {
		return nil, nil
	}
	if _, err := os.Stat(certFile); err != nil {
		return nil, nil
	}
	if _, err := os.Stat(keyFile); err != nil {
		return nil, nil
	}
	return tlsBlock(n), nil
}

func tlsBlock(n config.Node) map[string]any {
	return map[string]any{
		"enabled":          true,
		"certificate_path": n.CertFile,
		"key_path":         n.KeyFile,
	}
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
