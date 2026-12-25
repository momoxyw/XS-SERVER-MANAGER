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
		return false
	}
	return *n.SkipCertVerify
}

func nodeHostSNIPort(st *config.State, n config.Node) (host, sni string, port int) {
	globalDomain := ""
	if st != nil {
		globalDomain = strings.TrimSpace(st.Settings.Domain)
	}
	mode := strings.ToLower(strings.TrimSpace(n.Mode))
	host = firstNonEmpty(n.Domain, globalDomain, "127.0.0.1")
	sni = firstNonEmpty(n.SNI, n.Domain, globalDomain)
	port = 443
	if mode != "cdn" && n.Port > 0 {
		port = n.Port
	}
	return host, sni, port
}

// BuildShareLinks builds VLESS / VMess / Trojan / Hysteria2 share URIs.
func BuildShareLinks(st *config.State) []string {
	if st == nil {
		return nil
	}
	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var links []string

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		name := firstNonEmpty(n.Name, "node")
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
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
			links = append(links, fmt.Sprintf("vless://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name)))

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
			links = append(links, fmt.Sprintf("vmess://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name)))

		case "trojan":
			q := url.Values{}
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			links = append(links, fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
				n.Password, host, port, q.Encode(), url.PathEscape(name)))

		case "hysteria2":
			insecureVal := "0"
			if skipVerify {
				insecureVal = "1"
			}
			links = append(links, fmt.Sprintf("hysteria2://%s@%s:%d?insecure=%s&sni=%s#%s",
				n.Password, host, port, insecureVal, url.QueryEscape(sni), url.PathEscape(name)))
		}
	}
	return links
}

// BuildClashMetaYAML builds a Clash Meta proxy snippet with proper indentation and xhttp-opts.
func BuildClashMetaYAML(st *config.State) string {
	if st == nil {
		return ""
	}
	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var proxies []string
	var names []string

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		name := firstNonEmpty(n.Name, "node")
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
			if transport == "xhttp" {
				xhttpHost := firstNonEmpty(n.Domain, globalDomain, host)
				xhttpMode := firstNonEmpty(n.XHTTPMode, "auto")
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: "xhttp", xhttp-opts: {path: %q, host: %q, mode: %q}}`,
					name, host, port, n.UUID, skipVerify, sni, path, xhttpHost, xhttpMode,
				))
			} else {
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: %q}`,
					name, host, port, n.UUID, skipVerify, sni, transport,
				))
			}
			names = append(names, fmt.Sprintf("%q", name))

		case "vmess":
			proxies = append(proxies, fmt.Sprintf(
				`- {name: %q, type: vmess, server: %q, port: %d, uuid: %q, alterId: 0, cipher: auto, tls: true, skip-cert-verify: %t, servername: %q}`,
				name, host, port, n.UUID, skipVerify, sni,
			))
			names = append(names, fmt.Sprintf("%q", name))

		case "trojan":
			proxies = append(proxies, fmt.Sprintf(
				`- {name: %q, type: trojan, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			names = append(names, fmt.Sprintf("%q", name))

		case "hysteria2":
			proxies = append(proxies, fmt.Sprintf(
				`- {name: %q, type: hysteria2, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			names = append(names, fmt.Sprintf("%q", name))
		}
	}

	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, p := range proxies {
		b.WriteString(p + "\n")
	}
	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: PROXY\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	for _, cn := range names {
		b.WriteString("      - " + cn + "\n")
	}
	b.WriteString("      - DIRECT\n")
	return b.String()
}

// BuildSingBoxOutboundJSON builds sing-box outbounds preserving xhttp transport and tls.insecure.
func BuildSingBoxOutboundJSON(st *config.State) (string, error) {
	if st == nil {
		return "{}", nil
	}
	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var outbounds []singBoxOutbound
	var tags []string

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		name := firstNonEmpty(n.Name, "node")
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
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
				trCfg = map[string]interface{}{
					"type": "xhttp",
					"path": path,
					"host": firstNonEmpty(n.Domain, globalDomain, host),
					"mode": firstNonEmpty(n.XHTTPMode, "auto"),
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
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "vless",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				UUID:       n.UUID,
				TLS:        tlsCfg,
				Transport:  trCfg,
			})
			tags = append(tags, name)

		case "trojan":
			outbounds = append(outbounds, singBoxOutbound{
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
			tags = append(tags, name)
		}
	}

	selectorOutbounds := append(append([]string{}, tags...), "direct")
	all := append([]singBoxOutbound{
		{
			Type:      "selector",
			Tag:       "proxy",
			Outbounds: selectorOutbounds,
		},
	}, outbounds...)

	raw, err := json.MarshalIndent(singBoxSubDoc{Outbounds: all}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
