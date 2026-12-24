package nodes

import (
	"encoding/json"
	"os"
	"path/filepath"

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

func renderXray(s *config.State) error {
	inbounds := []map[string]any{}
	for _, n := range s.Nodes {
		if !n.Enabled || n.Core != "xray" {
			continue
		}
		listen := n.Listen
		if listen == "" {
			listen = "127.0.0.1"
		}
		inb := map[string]any{
			"tag":      n.ID,
			"listen":   listen,
			"port":     n.Port,
			"protocol": n.Protocol,
		}
		switch n.Protocol {
		case "vless":
			inb["settings"] = map[string]any{
				"clients":    []map[string]any{{"id": n.UUID}},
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

		// 传输层
		switch n.Transport {
		case "xhttp":
			inb["streamSettings"] = map[string]any{
				"network":       "xhttp",
				"xhttpSettings": map[string]any{"path": n.Path, "mode": "auto"},
			}
		case "grpc":
			inb["streamSettings"] = map[string]any{
				"network":      "grpc",
				"grpcSettings": map[string]any{"serviceName": n.Path},
			}
		case "ws":
			inb["streamSettings"] = map[string]any{
				"network":    "ws",
				"wsSettings": map[string]any{"path": n.Path},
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
		listen := n.Listen
		if listen == "" {
			listen = "::"
		}
		inb := map[string]any{
			"type":        n.Protocol,
			"tag":         n.ID,
			"listen":      listen,
			"listen_port": n.Port,
		}
		switch n.Protocol {
		case "hysteria2":
			inb["users"] = []map[string]any{{"password": n.Password}}
			inb["tls"] = tlsBlock(n)
		case "tuic":
			inb["users"] = []map[string]any{{"uuid": n.UUID, "password": n.Password}}
			inb["congestion_control"] = "bbr"
			inb["tls"] = tlsBlock(n)
		case "anytls":
			inb["users"] = []map[string]any{{"password": n.Password}}
			inb["tls"] = tlsBlock(n)
		case "trojan":
			inb["users"] = []map[string]any{{"password": n.Password}}
			inb["tls"] = tlsBlock(n)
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
