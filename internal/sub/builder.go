package sub

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

type singBoxOutbound struct {
	Type       string                 `json:"type"`
	Tag        string                 `json:"tag"`
	Server     string                 `json:"server,omitempty"`
	ServerPort int                    `json:"server_port,omitempty"`
	UUID       string                 `json:"uuid,omitempty"`
	Password   string                 `json:"password,omitempty"`
	Method     string                 `json:"method,omitempty"`
	TLS        map[string]interface{} `json:"tls,omitempty"`
	Transport  map[string]interface{} `json:"transport,omitempty"`
	Outbounds  []string               `json:"outbounds,omitempty"`
}

type singBoxSubDoc struct {
	Outbounds []singBoxOutbound `json:"outbounds"`
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func shouldSkipVerify(n config.Node) bool {
	if n.SkipCertVerify == nil {
		return true
	}
	return *n.SkipCertVerify
}

// BuildShareLinks renders VLESS/VMess/Trojan/Hysteria2 share links, Clash Meta YAML, and sing-box outbounds.
func BuildShareLinks(st *config.State) string {
	if st == nil {
		return ""
	}

	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var shareLines []string
	var clashProxies []string
	var clashNames []string
	var sbOutbounds []singBoxOutbound

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}

		name := firstNonEmpty(n.Name, "node")
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		mode := strings.ToLower(strings.TrimSpace(n.Mode))
		path := normalizePath(n.Path)

		host := firstNonEmpty(n.Domain, globalDomain, "127.0.0.1")
		sni := firstNonEmpty(n.SNI, n.Domain, globalDomain)
		port := 443
		if mode != "cdn" && n.Port > 0 {
			port = n.Port
		}
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
			q := url.Values{}
			q.Set("encryption", "none")
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			if transport != "" {
				q.Set("type", transport)
			}
			if transport == "xhttp" {
				xhttpHost := firstNonEmpty(n.Domain, globalDomain, host)
				xhttpMode := firstNonEmpty(n.XHTTPMode, "auto")
				q.Set("host", xhttpHost)
				q.Set("path", path)
				q.Set("mode", xhttpMode)
			} else if path != "/" || transport == "ws" || transport == "httpupgrade" {
				q.Set("path", path)
				if h := firstNonEmpty(n.Domain, globalDomain); h != "" {
					q.Set("host", h)
				}
			}

			uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name))
			shareLines = append(shareLines, uri)

			if transport == "xhttp" {
				xhttpHost := firstNonEmpty(n.Domain, globalDomain, host)
				xhttpMode := firstNonEmpty(n.XHTTPMode, "auto")
				clashProxies = append(clashProxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: "xhttp", xhttp-opts: {path: %q, host: %q, mode: %q}}`,
					name, host, port, n.UUID, skipVerify, sni, path, xhttpHost, xhttpMode,
				))
			} else {
				clashProxies = append(clashProxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: %q}`,
					name, host, port, n.UUID, skipVerify, sni, transport,
				))
			}
			clashNames = append(clashNames, fmt.Sprintf("%q", name))

			tlsCfg := map[string]interface{}{
				"enabled":  true,
				"insecure": skipVerify,
			}
			if sni != "" {
				tlsCfg["server_name"] = sni
			}

			var trCfg map[string]interface{}
			switch transport {
			case "xhttp":
				xhttpHost := firstNonEmpty(n.Domain, globalDomain, host)
				xhttpMode := firstNonEmpty(n.XHTTPMode, "auto")
				trCfg = map[string]interface{}{
					"type": "xhttp",
					"path": path,
					"host": xhttpHost,
					"mode": xhttpMode,
				}
			case "httpupgrade", "ws":
				trCfg = map[string]interface{}{
					"type": transport,
					"path": path,
				}
				if h := firstNonEmpty(n.Domain, globalDomain); h != "" {
					trCfg["headers"] = map[string]interface{}{"Host": h}
				}
			case "grpc":
				trCfg = map[string]interface{}{
					"type":         "grpc",
					"service_name": strings.TrimPrefix(path, "/"),
				}
			}

			sbOutbounds = append(sbOutbounds, singBoxOutbound{
				Type:       "vless",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				UUID:       n.UUID,
				TLS:        tlsCfg,
				Transport:  trCfg,
			})

		case "vmess":
			q := url.Values{}
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			if transport != "" {
				q.Set("type", transport)
				q.Set("path", path)
				if h := firstNonEmpty(n.Domain, globalDomain); h != "" {
					q.Set("host", h)
				}
			}
			uri := fmt.Sprintf("vmess://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name))
			shareLines = append(shareLines, uri)
			clashProxies = append(clashProxies, fmt.Sprintf(
				`- {name: %q, type: vmess, server: %q, port: %d, uuid: %q, alterId: 0, cipher: auto, tls: true, skip-cert-verify: %t, servername: %q}`,
				name, host, port, n.UUID, skipVerify, sni,
			))
			clashNames = append(clashNames, fmt.Sprintf("%q", name))

		case "trojan":
			q := url.Values{}
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			uri := fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
				n.Password, host, port, q.Encode(), url.PathEscape(name))
			shareLines = append(shareLines, uri)
			clashProxies = append(clashProxies, fmt.Sprintf(
				`- {name: %q, type: trojan, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			clashNames = append(clashNames, fmt.Sprintf("%q", name))
			sbOutbounds = append(sbOutbounds, singBoxOutbound{
				Type:       "trojan",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				Password:   n.Password,
				TLS: map[string]interface{}{
					"enabled":     true,
					"insecure":    skipVerify,
					"server_name": sni,
				},
			})

		case "hysteria2":
			insecureVal := "0"
			if skipVerify {
				insecureVal = "1"
			}
			uri := fmt.Sprintf("hysteria2://%s@%s:%d?insecure=%s&sni=%s#%s",
				n.Password, host, port, insecureVal, url.QueryEscape(sni), url.PathEscape(name))
			shareLines = append(shareLines, uri)
			clashProxies = append(clashProxies, fmt.Sprintf(
				`- {name: %q, type: hysteria2, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			clashNames = append(clashNames, fmt.Sprintf("%q", name))
		}
	}

	var clashYAML strings.Builder
	clashYAML.WriteString("proxies:\n")
	for _, p := range clashProxies {
		clashYAML.WriteString(p + "\n")
	}
	clashYAML.WriteString("proxy-groups:\n")
	clashYAML.WriteString("  - name: PROXY\n")
	clashYAML.WriteString("    type: select\n")
	clashYAML.WriteString("    proxies:\n")
	for _, cn := range clashNames {
		clashYAML.WriteString("      - " + cn + "\n")
	}
	clashYAML.WriteString("      - DIRECT\n")

	selectorOutbounds := make([]string, 0, len(sbOutbounds)+1)
	for _, o := range sbOutbounds {
		selectorOutbounds = append(selectorOutbounds, o.Tag)
	}
	selectorOutbounds = append(selectorOutbounds, "direct")

	outbounds := make([]singBoxOutbound, 0, len(sbOutbounds)+1)
	outbounds = append(outbounds, singBoxOutbound{
		Type:      "selector",
		Tag:       "proxy",
		Outbounds: selectorOutbounds,
	})
	outbounds = append(outbounds, sbOutbounds...)

	sbJSON, _ := json.MarshalIndent(singBoxSubDoc{Outbounds: outbounds}, "", "  ")

	var out strings.Builder
	out.WriteString("--- 分享链接 ---\n")
	out.WriteString(strings.Join(shareLines, "\n") + "\n")
	out.WriteString("--- Clash Meta ---\n")
	out.WriteString(clashYAML.String() + "\n")
	out.WriteString("--- sing-box outbounds ---\n")
	out.WriteString(string(sbJSON))
	return out.String()
}
