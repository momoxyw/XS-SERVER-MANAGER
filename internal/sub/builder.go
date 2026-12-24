package sub

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

// BuildShareLinks 生成所有已启用节点的分享链接
func BuildShareLinks(s *config.State) []string {
	var links []string
	for _, n := range s.Nodes {
		if !n.Enabled {
			continue
		}
		host := n.Domain
		if host == "" {
			host = s.Settings.Domain
		}
		port := 443
		if n.Mode == "direct" {
			port = n.Port
		}

		switch n.Protocol {
		case "vless":
			q := url.Values{}
			q.Set("encryption", "none")
			q.Set("security", "tls")
			q.Set("sni", host)
			if n.Transport != "" {
				q.Set("type", n.Transport)
			}
			if n.Path != "" {
				if n.Transport == "grpc" {
					q.Set("serviceName", strings.Trim(n.Path, "/"))
				} else {
					q.Set("path", n.Path)
				}
			}
			links = append(links, fmt.Sprintf("vless://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(n.Name)))
		case "hysteria2":
			links = append(links, fmt.Sprintf("hysteria2://%s@%s:%d?sni=%s&insecure=0#%s",
				n.Password, host, n.Port, host, url.PathEscape(n.Name)))
		case "tuic":
			links = append(links, fmt.Sprintf("tuic://%s:%s@%s:%d?sni=%s&congestion_control=bbr#%s",
				n.UUID, n.Password, host, n.Port, host, url.PathEscape(n.Name)))
		case "trojan":
			links = append(links, fmt.Sprintf("trojan://%s@%s:%d?security=tls&sni=%s#%s",
				n.Password, host, port, host, url.PathEscape(n.Name)))
		}
	}
	return links
}

// BuildSingBoxOutboundJSON 生成客户端可用的 sing-box outbounds JSON
func BuildSingBoxOutboundJSON(s *config.State) (string, error) {
	outbounds := []map[string]any{}
	tags := []string{}

	for _, n := range s.Nodes {
		if !n.Enabled {
			continue
		}
		server := n.Domain
		if server == "" {
			server = s.Settings.Domain
		}
		port := 443
		if n.Mode == "direct" {
			port = n.Port
		}

		item := map[string]any{
			"tag":         n.Name,
			"server":      server,
			"server_port": port,
		}
		switch n.Protocol {
		case "vless":
			item["type"] = "vless"
			item["uuid"] = n.UUID
			item["tls"] = map[string]any{"enabled": true, "server_name": server}
			if n.Transport == "xhttp" || n.Transport == "ws" {
				item["transport"] = map[string]any{
					"type": "httpupgrade",
					"path": n.Path,
				}
			}
		case "hysteria2":
			item["type"] = "hysteria2"
			item["password"] = n.Password
			item["tls"] = map[string]any{"enabled": true, "server_name": server}
		case "tuic":
			item["type"] = "tuic"
			item["uuid"] = n.UUID
			item["password"] = n.Password
			item["tls"] = map[string]any{"enabled": true, "server_name": server}
		default:
			continue
		}
		outbounds = append(outbounds, item)
		tags = append(tags, n.Name)
	}

	selector := map[string]any{
		"type":      "selector",
		"tag":       "proxy",
		"outbounds": append(tags, "direct"),
	}
	all := append([]map[string]any{selector}, outbounds...)
	raw, err := json.MarshalIndent(map[string]any{"outbounds": all}, "", "  ")
	return string(raw), err
}

// BuildClashMetaYAML 生成 Clash Meta (Mihomo) 代理段 YAML
func BuildClashMetaYAML(s *config.State) string {
	var proxies strings.Builder
	var names []string
	proxies.WriteString("proxies:\n")

	for _, n := range s.Nodes {
		if !n.Enabled {
			continue
		}
		server := n.Domain
		if server == "" {
			server = s.Settings.Domain
		}
		port := 443
		if n.Mode == "direct" {
			port = n.Port
		}

		switch n.Protocol {
		case "hysteria2":
			fmt.Fprintf(&proxies, "  - {name: %q, type: hysteria2, server: %q, port: %d, password: %q, sni: %q}\n",
				n.Name, server, port, n.Password, server)
			names = append(names, n.Name)
		case "tuic":
			fmt.Fprintf(&proxies, "  - {name: %q, type: tuic, server: %q, port: %d, uuid: %q, password: %q, sni: %q}\n",
				n.Name, server, port, n.UUID, n.Password, server)
			names = append(names, n.Name)
		case "vless":
			fmt.Fprintf(&proxies, "  - {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, servername: %q, network: %q}\n",
				n.Name, server, port, n.UUID, server, n.Transport)
			names = append(names, n.Name)
		}
	}

	proxies.WriteString("proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n")
	for _, name := range names {
		fmt.Fprintf(&proxies, "      - %q\n", name)
	}
	proxies.WriteString("      - DIRECT\n")
	return proxies.String()
}
