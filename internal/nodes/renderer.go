package nodes

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

// RenderAll 根据 state.json 重新生成 Xray 与 sing-box 运行配置
func RenderAll(s *config.State) error {
	if err := os.MkdirAll(config.RuntimeDir, 0o755); err != nil {
		return err
	}
	if err := renderXray(s); err != nil {
		return err
	}
	return renderSingBox(s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func renderXray(s *config.State) error {
	inbounds := []map[string]any{}
	for _, n := range s.Nodes {
		if !n.Enabled || n.Core != "xray" {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		if proto == "hysteria2" {
			continue
		}

		listen := firstNonEmpty(n.Listen, "127.0.0.1")
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		sec := strings.ToLower(firstNonEmpty(n.Security, n.TLSType))

		inb := map[string]any{
			"tag":      n.ID,
			"listen":   listen,
			"port":     n.Port,
			"protocol": proto,
		}

		switch proto {
		case "vless":
			flow := ""
			if sec == "reality" {
				flow = firstNonEmpty(n.Flow, "xtls-rprx-vision")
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
			inb["settings"] = map[string]any{
				"method":   n.Method,
				"password": n.Password,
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
			inb["streamSettings"] = map[string]any{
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
		} else {
			switch transport {
			case "xhttp":
				mode := firstNonEmpty(n.XHTTPMode, "auto")
				inb["streamSettings"] = map[string]any{
					"network":       "xhttp",
					"xhttpSettings": map[string]any{"path": n.Path, "mode": mode},
				}
			case "grpc":
				svc := strings.TrimPrefix(firstNonEmpty(n.Path, "grpc"), "/")
				inb["streamSettings"] = map[string]any{
					"network":      "grpc",
					"grpcSettings": map[string]any{"serviceName": svc},
				}
			case "ws":
				inb["streamSettings"] = map[string]any{
					"network":    "ws",
					"wsSettings": map[string]any{"path": n.Path},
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
	for _, n := range s.Nodes {
		if !n.Enabled || n.Core != "sing-box" {
			continue
		}
		listen := firstNonEmpty(n.Listen, "::")
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		inb := map[string]any{
			"type":        proto,
			"tag":         n.ID,
			"listen":      listen,
			"listen_port": n.Port,
		}
		switch proto {
		case "hysteria2":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg := tlsBlockWithState(s, n); tlsCfg != nil {
				inb["tls"] = tlsCfg
			}
		case "tuic":
			inb["users"] = []map[string]any{{"uuid": n.UUID, "password": n.Password}}
			inb["congestion_control"] = "bbr"
			if tlsCfg := tlsBlockWithState(s, n); tlsCfg != nil {
				inb["tls"] = tlsCfg
			}
		case "anytls":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg := tlsBlockWithState(s, n); tlsCfg != nil {
				inb["tls"] = tlsCfg
			}
		case "trojan":
			inb["users"] = []map[string]any{{"password": n.Password}}
			if tlsCfg := tlsBlockWithState(s, n); tlsCfg != nil {
				inb["tls"] = tlsCfg
			}
		case "shadowsocks":
			inb["method"] = n.Method
			inb["password"] = n.Password
		}
		inbounds = append(inbounds, inb)
	}

	cfg := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  inbounds,
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
	}
	return writeJSON(filepath.Join(config.RuntimeDir, "singbox.json"), cfg)
}

func tlsBlockWithState(s *config.State, n config.Node) map[string]any {
	var globalEmail, globalToken, globalDomain string
	if s != nil {
		globalEmail = s.Settings.ACMEEmail
		globalToken = s.Settings.CFAPIToken
		globalDomain = s.Settings.Domain
	}
	domain := firstNonEmpty(n.ACMEDomain, n.SNI, n.Domain, globalDomain)
	email := firstNonEmpty(n.ACMEEmail, globalEmail)
	token := firstNonEmpty(n.CFAPIToken, globalToken)

	if n.ACMEEnabled && domain != "" && token != "" {
		acme := map[string]any{
			"domain": []string{domain},
			"dns01_challenge": map[string]any{
				"provider":  "cloudflare",
				"api_token": token,
			},
		}
		if email != "" {
			acme["email"] = email
		}
		return map[string]any{
			"enabled":     true,
			"server_name": domain,
			"acme":        acme,
		}
	}

	certFile := strings.TrimSpace(n.CertFile)
	keyFile := strings.TrimSpace(n.KeyFile)
	if certFile == "" || keyFile == "" {
		return nil
	}
	if _, err := os.Stat(certFile); err != nil {
		return nil
	}
	if _, err := os.Stat(keyFile); err != nil {
		return nil
	}
	return tlsBlock(n)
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
	return os.WriteFile(path, b, 0o600)
}
