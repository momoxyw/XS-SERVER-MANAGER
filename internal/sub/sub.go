package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

type singBoxOutbound struct {
	Type       string                 `json:"type"`
	Tag        string                 `json:"tag"`
	Server     string                 `json:"server,omitempty"`
	ServerPort int                    `json:"server_port,omitempty"`
	UUID       string                 `json:"uuid,omitempty"`
	Security   string                 `json:"security,omitempty"`
	AlterID    int                    `json:"alter_id,omitempty"`
	Password   string                 `json:"password,omitempty"`
	Method     string                 `json:"method,omitempty"`
	Flow       string                 `json:"flow,omitempty"`
	TLS        map[string]interface{} `json:"tls,omitempty"`
	Transport  map[string]interface{} `json:"transport,omitempty"`
	Outbounds  []string               `json:"outbounds,omitempty"`
}

type singBoxSubDoc struct {
	Outbounds []singBoxOutbound `json:"outbounds"`
}

var (
	ipOnce     sync.Once
	cachedIPv4 string
)

func detectPublicIP() string {
	ipOnce.Do(func() {
		client := &http.Client{Timeout: 3 * time.Second}
		for _, endpoint := range []string{
			"https://api.ipify.org",
			"https://ifconfig.me/ip",
		} {
			resp, err := client.Get(endpoint)
			if err != nil {
				continue
			}
			buf := make([]byte, 64)
			n, _ := resp.Body.Read(buf)
			_ = resp.Body.Close()
			ip := strings.TrimSpace(string(buf[:n]))
			if ip != "" {
				cachedIPv4 = ip
				return
			}
		}
	})
	return cachedIPv4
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

func normalizeProto(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "shdowsocks", "shadowscoks", "ss":
		return "shadowsocks"
	default:
		return p
	}
}

func normalizeSSMethod(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return config.DefaultSSMethod
	}
	return m
}

// 默认不跳过证书验证（insecure=false / skip-cert-verify: false），仅当显式配置 skip_cert_verify=true 时才跳过
func shouldSkipVerify(n config.Node) bool {
	if n.SkipCertVerify != nil {
		return *n.SkipCertVerify
	}
	return false
}

func nodeSecurity(n config.Node) string {
	sec := strings.ToLower(strings.TrimSpace(n.Security))
	if sec == "" {
		sec = strings.ToLower(strings.TrimSpace(n.TLSType))
	}
	if sec == "" {
		if strings.EqualFold(strings.TrimSpace(n.Mode), "direct") && strings.TrimSpace(n.RealityPublicKey) != "" {
			return "reality"
		}
		return "tls"
	}
	return sec
}

func effectiveRealityFlow(n config.Node, transport string) string {
	if strings.EqualFold(strings.TrimSpace(transport), "xhttp") {
		flow := strings.TrimSpace(n.Flow)
		if strings.EqualFold(flow, "xtls-rprx-vision") {
			return ""
		}
		return flow
	}
	return firstNonEmpty(n.Flow, "xtls-rprx-vision")
}

func nodeHostSNIPort(st *config.State, n config.Node) (host, sni string, port int) {
	globalDomain := ""
	if st != nil {
		globalDomain = strings.TrimSpace(st.Settings.Domain)
	}
	mode := strings.ToLower(strings.TrimSpace(n.Mode))
	sec := nodeSecurity(n)

	if mode == "direct" {
    acmeDomain := strings.TrimSpace(n.ACMEDomain)
    nodeSNI := strings.TrimSpace(n.SNI)
    nodeDomain := strings.TrimSpace(n.Domain)

    if n.ACMEEnabled && acmeDomain != "" {
        host = acmeDomain
    } else {
        host = firstNonEmpty(nodeDomain, nodeSNI, detectPublicIP(), "127.0.0.1")
    }
    if sec == "reality" {
        sni = firstNonEmpty(n.RealityServerName, nodeSNI, "www.microsoft.com")
    } else {
        sni = firstNonEmpty(acmeDomain, nodeSNI, nodeDomain)
        if sni == "" && !n.ACMEEnabled {
            sni = globalDomain
        }
    }
    port = 443
    if n.Port > 0 {
        port = n.Port
    }
    return host, sni, port
	}

	host = firstNonEmpty(n.Domain, globalDomain, "127.0.0.1")
	sni = firstNonEmpty(n.SNI, n.Domain, globalDomain)
	port = 443
	return host, sni, port
}

func uniqueTag(base string, used map[string]int) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "node"
	}
	count := used[base]
	used[base] = count + 1
	if count == 0 {
		return base
	}
	return fmt.Sprintf("%s-%d", base, count+1)
}

// BuildShareLinks builds VLESS / VMess / Trojan / Hysteria2 / AnyTLS / Shadowsocks share URIs.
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
		proto := normalizeProto(n.Protocol)
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
		sec := nodeSecurity(n)
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			q := url.Values{}
			q.Set("encryption", "none")
			if transport != "" {
				q.Set("type", transport)
			}

			if sec == "reality" {
				q.Set("security", "reality")
				if flow := effectiveRealityFlow(n, transport); flow != "" {
					q.Set("flow", flow)
				}
				q.Set("fp", firstNonEmpty(n.Fingerprint, "chrome"))
				if sni != "" {
					q.Set("sni", sni)
				}
				if n.RealityPublicKey != "" {
					q.Set("pbk", strings.TrimSpace(n.RealityPublicKey))
				}
				if n.RealityShortID != "" {
					q.Set("sid", strings.TrimSpace(n.RealityShortID))
				}
			} else if sec == "none" {
				q.Set("security", "none")
			} else {
				q.Set("security", "tls")
				if sni != "" {
					q.Set("sni", sni)
				}
				if skipVerify {
					q.Set("allowInsecure", "1")
				}
			}

			switch transport {
			case "xhttp":
				q.Set("host", firstNonEmpty(n.Domain, globalDomain, host))
				q.Set("path", path)
				q.Set("mode", firstNonEmpty(n.XHTTPMode, "auto"))
			case "grpc":
				svc := strings.TrimPrefix(firstNonEmpty(n.Path, "grpc"), "/")
				q.Set("serviceName", svc)
				q.Set("mode", "gun")
			case "ws", "httpupgrade":
				q.Set("path", path)
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" && sec != "reality" {
					q.Set("host", h)
				}
			default:
				if path != "/" {
					q.Set("path", path)
				}
			}
			if n.PQEnabled {
				q.Set("pq", "1")
			}

			links = append(links, fmt.Sprintf("vless://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name)))

		case "vmess":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			q := url.Values{}
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			if transport != "" && transport != "tcp" {
				q.Set("type", transport)
				q.Set("path", path)
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" {
					q.Set("host", h)
				}
			}
			links = append(links, fmt.Sprintf("vmess://%s@%s:%d?%s#%s",
				n.UUID, host, port, q.Encode(), url.PathEscape(name)))

		case "trojan":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			q := url.Values{}
			q.Set("security", "tls")
			if sni != "" {
				q.Set("sni", sni)
			}
			if skipVerify {
				q.Set("allowInsecure", "1")
			}
			if transport != "" && transport != "tcp" {
				q.Set("type", transport)
				q.Set("path", path)
				if wsHost := firstNonEmpty(n.Domain, globalDomain, host); wsHost != "" {
					q.Set("host", wsHost)
				}
			}
			links = append(links, fmt.Sprintf("trojan://%s@%s:%d?%s#%s",
				n.Password, host, port, q.Encode(), url.PathEscape(name)))

		case "hysteria2":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			insecureVal := "0"
			if skipVerify {
				insecureVal = "1"
			}
			links = append(links, fmt.Sprintf("hysteria2://%s@%s:%d?insecure=%s&sni=%s#%s",
				n.Password, host, port, insecureVal, url.QueryEscape(sni), url.PathEscape(name)))

		case "anytls":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			insecureVal := "0"
			if skipVerify {
				insecureVal = "1"
			}
			q := url.Values{}
			q.Set("insecure", insecureVal)
			if sni != "" {
				q.Set("sni", sni)
			}
			links = append(links, fmt.Sprintf("anytls://%s@%s:%d?%s#%s",
				n.Password, host, port, q.Encode(), url.PathEscape(name)))

		case "shadowsocks":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			method := normalizeSSMethod(n.Method)
			userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + n.Password))
			q := url.Values{}
			if transport == "ws" {
				pluginParts := []string{"v2ray-plugin", "mode=websocket", "tls"}
				if path != "/" {
					pluginParts = append(pluginParts, "path="+path)
				}
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" {
					pluginParts = append(pluginParts, "host="+h)
				}
				q.Set("plugin", strings.Join(pluginParts, ";"))
			}
			raw := fmt.Sprintf("ss://%s@%s:%d", userInfo, host, port)
			if enc := q.Encode(); enc != "" {
				raw += "?" + enc
			}
			links = append(links, raw+"#"+url.PathEscape(name))
		}
	}
	return links
}

// BuildClashMetaYAML builds a Clash Meta proxy snippet with proper indentation, reality and transport opts.
func BuildClashMetaYAML(st *config.State) string {
	if st == nil {
		return ""
	}
	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var proxies []string
	var names []string
	used := map[string]int{}

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		name := uniqueTag(firstNonEmpty(n.Name, "node"), used)
		proto := normalizeProto(n.Protocol)
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
		sec := nodeSecurity(n)
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			if sec == "reality" {
				flow := effectiveRealityFlow(n, transport)
				fp := firstNonEmpty(n.Fingerprint, "chrome")
				if flow != "" {
					proxies = append(proxies, fmt.Sprintf(
						`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, udp: true, flow: %q, tls: true, client-fingerprint: %q, reality-opts: {public-key: %q, short-id: %q}, servername: %q, network: %q}`,
						name, host, port, n.UUID, flow, fp, n.RealityPublicKey, n.RealityShortID, sni, firstNonEmpty(transport, "tcp"),
					))
				} else {
					proxies = append(proxies, fmt.Sprintf(
						`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, udp: true, tls: true, client-fingerprint: %q, reality-opts: {public-key: %q, short-id: %q}, servername: %q, network: %q}`,
						name, host, port, n.UUID, fp, n.RealityPublicKey, n.RealityShortID, sni, firstNonEmpty(transport, "tcp"),
					))
				}
			} else if transport == "xhttp" {
				xhttpHost := firstNonEmpty(n.Domain, globalDomain, host)
				xhttpMode := firstNonEmpty(n.XHTTPMode, "auto")
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: "xhttp", xhttp-opts: {path: %q, host: %q, mode: %q}}`,
					name, host, port, n.UUID, skipVerify, sni, path, xhttpHost, xhttpMode,
				))
			} else if transport == "grpc" {
				svc := strings.TrimPrefix(firstNonEmpty(n.Path, "grpc"), "/")
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: "grpc", grpc-opts: {grpc-service-name: %q}}`,
					name, host, port, n.UUID, skipVerify, sni, svc,
				))
			} else {
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vless, server: %q, port: %d, uuid: %q, tls: true, skip-cert-verify: %t, servername: %q, network: %q}`,
					name, host, port, n.UUID, skipVerify, sni, firstNonEmpty(transport, "tcp"),
				))
			}
			names = append(names, fmt.Sprintf("%q", name))

		case "vmess":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			if transport == "ws" {
				wsHost := firstNonEmpty(n.Domain, globalDomain, host)
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vmess, server: %q, port: %d, uuid: %q, alterId: 0, cipher: auto, tls: true, skip-cert-verify: %t, servername: %q, network: "ws", ws-opts: {path: %q, headers: {Host: %q}}}`,
					name, host, port, n.UUID, skipVerify, sni, path, wsHost,
				))
			} else {
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: vmess, server: %q, port: %d, uuid: %q, alterId: 0, cipher: auto, tls: true, skip-cert-verify: %t, servername: %q}`,
					name, host, port, n.UUID, skipVerify, sni,
				))
			}
			names = append(names, fmt.Sprintf("%q", name))

		case "trojan":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			if transport == "ws" {
				wsHost := firstNonEmpty(n.Domain, globalDomain, host)
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: trojan, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q, network: "ws", ws-opts: {path: %q, headers: {Host: %q}}}`,
					name, host, port, n.Password, skipVerify, sni, path, wsHost,
				))
			} else {
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: trojan, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
					name, host, port, n.Password, skipVerify, sni,
				))
			}
			names = append(names, fmt.Sprintf("%q", name))

		case "hysteria2":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			proxies = append(proxies, fmt.Sprintf(
				`- {name: %q, type: hysteria2, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			names = append(names, fmt.Sprintf("%q", name))

		case "anytls":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			proxies = append(proxies, fmt.Sprintf(
				`- {name: %q, type: anytls, server: %q, port: %d, password: %q, skip-cert-verify: %t, sni: %q}`,
				name, host, port, n.Password, skipVerify, sni,
			))
			names = append(names, fmt.Sprintf("%q", name))

		case "shadowsocks":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			method := normalizeSSMethod(n.Method)
			if transport == "ws" {
				wsHost := firstNonEmpty(n.Domain, globalDomain, host)
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: ss, server: %q, port: %d, cipher: %q, password: %q, udp: true, plugin: "v2ray-plugin", plugin-opts: {mode: "websocket", tls: true, skip-cert-verify: %t, host: %q, path: %q}}`,
					name, host, port, method, n.Password, skipVerify, wsHost, path,
				))
			} else {
				proxies = append(proxies, fmt.Sprintf(
					`- {name: %q, type: ss, server: %q, port: %d, cipher: %q, password: %q, udp: true}`,
					name, host, port, method, n.Password,
				))
			}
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

// BuildSingBoxOutboundJSON builds sing-box outbounds preserving reality, pq, and transport settings.
func BuildSingBoxOutboundJSON(st *config.State) (string, error) {
	if st == nil {
		return "{}", nil
	}
	globalDomain := strings.TrimSpace(st.Settings.Domain)
	var outbounds []singBoxOutbound
	var tags []string
	used := map[string]int{}

	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		name := uniqueTag(firstNonEmpty(n.Name, "node"), used)
		proto := normalizeProto(n.Protocol)
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		path := normalizePath(n.Path)
		host, sni, port := nodeHostSNIPort(st, n)
		sec := nodeSecurity(n)
		skipVerify := shouldSkipVerify(n)

		switch proto {
		case "vless":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			tlsCfg := map[string]interface{}{
				"enabled": true,
			}
			if sni != "" {
				tlsCfg["server_name"] = sni
			}
			flow := ""
			if sec == "reality" {
				flow = effectiveRealityFlow(n, transport)
				tlsCfg["utls"] = map[string]interface{}{
					"enabled":     true,
					"fingerprint": firstNonEmpty(n.Fingerprint, "chrome"),
				}
				tlsCfg["reality"] = map[string]interface{}{
					"enabled":    true,
					"public_key": n.RealityPublicKey,
					"short_id":   n.RealityShortID,
				}
			} else {
				tlsCfg["insecure"] = skipVerify
			}
			if n.PQEnabled {
				tlsCfg["pq"] = map[string]interface{}{
					"enabled": true,
				}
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
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" {
					trCfg["headers"] = map[string]interface{}{"Host": h}
				}
			case "grpc":
				trCfg = map[string]interface{}{
					"type":         "grpc",
					"service_name": strings.TrimPrefix(firstNonEmpty(n.Path, "grpc"), "/"),
				}
			}
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "vless",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				UUID:       n.UUID,
				Flow:       flow,
				TLS:        tlsCfg,
				Transport:  trCfg,
			})
			tags = append(tags, name)

		case "vmess":
			if strings.TrimSpace(n.UUID) == "" {
				continue
			}
			var trCfg map[string]interface{}
			if transport == "ws" || transport == "httpupgrade" {
				trCfg = map[string]interface{}{"type": transport, "path": path}
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" {
					trCfg["headers"] = map[string]interface{}{"Host": h}
				}
			}
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "vmess",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				UUID:       n.UUID,
				Security:   "auto",
				AlterID:    0,
				TLS: map[string]interface{}{
					"enabled":     true,
					"insecure":    skipVerify,
					"server_name": sni,
				},
				Transport: trCfg,
			})
			tags = append(tags, name)

		case "trojan":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			var trCfg map[string]interface{}
			if transport == "ws" {
				trCfg = map[string]interface{}{"type": "ws", "path": path}
				if h := firstNonEmpty(n.Domain, globalDomain, host); h != "" {
					trCfg["headers"] = map[string]interface{}{"Host": h}
				}
			}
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
				Transport: trCfg,
			})
			tags = append(tags, name)

		case "hysteria2":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "hysteria2",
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

		case "anytls":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "anytls",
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

		case "shadowsocks":
			if strings.TrimSpace(n.Password) == "" {
				continue
			}
			outbounds = append(outbounds, singBoxOutbound{
				Type:       "shadowsocks",
				Tag:        name,
				Server:     host,
				ServerPort: port,
				Method:     normalizeSSMethod(n.Method),
				Password:   n.Password,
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
