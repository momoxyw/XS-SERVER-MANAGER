package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/backup"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/cert"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/core"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/diag"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/nodes"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/proxy"
	"github.com/momoxyw/XS-SERVER-MANAGER/internal/sub"
)

var Version = "dev"

const (
	updateCacheFile  = "/opt/proxy-mgr/data/update-check.json"
	updateCheckTTL   = 6 * time.Hour
	latestReleaseURL = "https://api.github.com/repos/momoxyw/XS-SERVER-MANAGER/releases/latest"
)

type updateCheckCache struct {
	CheckedAt     time.Time `json:"checked_at"`
	LatestVersion string    `json:"latest_version"`
}

func normalizeVer(v string) string {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return v
}

func parseSemverParts(v string) ([3]int, bool) {
	var out [3]int
	v = normalizeVer(v)
	if v == "" || v == "dev" {
		return out, false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return out, false
	}
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func isNewerVersion(current, latest string) bool {
	cur, ok1 := parseSemverParts(current)
	lat, ok2 := parseSemverParts(latest)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if lat[i] != cur[i] {
			return lat[i] > cur[i]
		}
	}
	return false
}

func fetchLatestReleaseVersion(ghProxy string) string {
	url := latestReleaseURL
	if p := strings.TrimRight(strings.TrimSpace(ghProxy), "/"); p != "" {
		url = p + "/" + url
	}
	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "proxy-mgr/"+Version)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ""
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return ""
	}
	return strings.TrimSpace(payload.TagName)
}

func checkUpdateAsync(ghProxy string, noticeCh chan<- string) {
	defer close(noticeCh)
	if os.Getenv("PROXY_MGR_NO_UPDATE_CHECK") == "1" {
		return
	}

	var cache updateCheckCache
	if raw, err := os.ReadFile(updateCacheFile); err == nil {
		_ = json.Unmarshal(raw, &cache)
	}

	latest := cache.LatestVersion
	if latest == "" || time.Since(cache.CheckedAt) >= updateCheckTTL {
		if fetched := fetchLatestReleaseVersion(ghProxy); fetched != "" {
			latest = fetched
			_ = os.MkdirAll(filepath.Dir(updateCacheFile), 0o755)
			if data, err := json.Marshal(updateCheckCache{
				CheckedAt:     time.Now(),
				LatestVersion: latest,
			}); err == nil {
				_ = os.WriteFile(updateCacheFile, data, 0o600)
			}
		}
	}

	if latest != "" && isNewerVersion(Version, latest) {
		noticeCh <- fmt.Sprintf("发现新版本: %s (当前: %s)，可在 9 -> e 升级。", latest, Version)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "daemon" {
		runDaemon()
		return
	}

	st, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "加载状态失败: %v\n", err)
		os.Exit(1)
	}

	noticeCh := make(chan string, 1)
	go checkUpdateAsync(st.Settings.GHProxy, noticeCh)

	printedNotice := false
	reader := bufio.NewReader(os.Stdin)
	for {
		if !printedNotice {
			select {
			case msg := <-noticeCh:
				if msg != "" {
					fmt.Printf("\n[提示] %s\n", msg)
				}
				printedNotice = true
			default:
			}
		}
		printMenu(st)
		switch readLine(reader, "请选择 [0-9]: ") {
		case "1":
			menuCore(reader, st)
		case "2":
			menuNodes(reader, st)
		case "3":
			menuProxy(reader, st)
		case "4":
			menuDirect(reader, st)
		case "5":
			menuCert(reader, st)
		case "6":
			menuSubscription(st)
		case "7":
			menuBackup(reader, st)
		case "8":
			menuDiagnostics(reader, st)
		case "9":
			if menuSettings(reader, st) {
				return
			}
		case "0":
			fmt.Println("已退出。")
			return
		default:
			fmt.Println("无效输入，请重新选择。")
		}
	}
}

func printMenu(st *config.State) {
	fmt.Printf("\n=== Proxy Manager (%s) | 反代:%s | 域名:%s ===\n",
		Version, st.Settings.ReverseProxy, emptyDash(st.Settings.Domain))
	fmt.Println("1. 核心与反代管理 (Xray / sing-box / Caddy / Nginx)")
	fmt.Println("2. 协议与节点管理")
	fmt.Println("3. CDN 与反向代理 (Caddy / Nginx)")
	fmt.Println("4. 直连入口管理 (端口/冲突/防火墙)")
	fmt.Println("5. TLS 证书管理")
	fmt.Println("6. 分享与订阅")
	fmt.Println("7. 备份与恢复")
	fmt.Println("8. 诊断与维护")
	fmt.Println("9. 系统设置")
	fmt.Println("0. 退出")
}

func runDaemon() {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		st, err := config.Load()
		if err == nil && st.Settings.AutoBackup {
			_, _ = backup.CreateArchive("auto")
		}
		<-ticker.C
	}
}

func restartUnitIfActive(unit string) {
	if exec.Command("systemctl", "is-active", "--quiet", unit).Run() != nil {
		return
	}
	if out, err := exec.Command("systemctl", "restart", unit).CombinedOutput(); err != nil {
		fmt.Printf("重启 %s 失败: %v (%s)\n", unit, err, strings.TrimSpace(string(out)))
	} else {
		fmt.Printf("已重启 %s\n", unit)
	}
}

func restartEnabledCores(st *config.State) {
	needXray := false
	needSingBox := false
	for _, n := range st.Nodes {
		if !n.Enabled {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(n.Core)) {
		case "xray":
			needXray = true
		case "sing-box", "singbox":
			needSingBox = true
		}
	}
	if needXray {
		restartUnitIfActive("proxy-mgr-xray.service")
	}
	if needSingBox {
		restartUnitIfActive("proxy-mgr-singbox.service")
	}
}

func normalizeProtoInput(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "shdowsocks", "shadowscoks", "ss":
		return "shadowsocks"
	default:
		return p
	}
}

func newUUIDv4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func parseX25519Output(txt string) (priv, pub string) {
	rePriv := regexp.MustCompile(`(?im)^(?:private\s*key):\s*([A-Za-z0-9_-]+)`)
	rePub := regexp.MustCompile(`(?im)^(?:password\s*\(public\s*key\)|public\s*key):\s*([A-Za-z0-9_-]+)`)
	mPriv := rePriv.FindStringSubmatch(txt)
	mPub := rePub.FindStringSubmatch(txt)
	if len(mPriv) == 2 {
		priv = mPriv[1]
	}
	if len(mPub) == 2 {
		pub = mPub[1]
	}
	return priv, pub
}

func generateX25519Keypair() (priv, pub string) {
	xrayBin := config.BinDir + "/xray"
	if out, err := exec.Command(xrayBin, "x25519").Output(); err == nil {
		p, k := parseX25519Output(string(out))
		if p != "" && k != "" {
			if out2, err2 := exec.Command(xrayBin, "x25519", "-i", p).Output(); err2 == nil {
				p2, k2 := parseX25519Output(string(out2))
				if p2 != "" {
					p = p2
				}
				if k2 != "" {
					k = k2
				}
			}
			return p, k
		}
	}
	curve := ecdh.X25519()
	key, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", ""
	}
	priv = base64.RawURLEncoding.EncodeToString(key.Bytes())
	pub = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	return priv, pub
}

func normalizeX25519PrivateKey(priv string) string {
	priv = strings.TrimSpace(priv)
	if priv == "" {
		return ""
	}
	if out, err := exec.Command(config.BinDir+"/xray", "x25519", "-i", priv).Output(); err == nil {
		if p, _ := parseX25519Output(string(out)); p != "" {
			return p
		}
	}
	return priv
}

func confirmUninstall(r *bufio.Reader, name string, st *config.State) bool {
	if st != nil && strings.EqualFold(strings.TrimSpace(st.Settings.ReverseProxy), name) {
		fmt.Printf("警告: %s 当前正被设为 ReverseProxy\n", name)
	}
	return strings.EqualFold(readLine(r, fmt.Sprintf("确认卸载 %s? (y/N): ", name)), "y")
}

func menuCore(r *bufio.Reader, st *config.State) {
	fmt.Printf("状态 -> xray: %s | sing-box: %s | caddy: %s | nginx: %s\n",
		core.Status("xray"),
		core.Status("sing-box"),
		proxy.UnitStatus("caddy"),
		proxy.UnitStatus("nginx"),
	)
	fmt.Println("核心: a) 安装/更新 Xray  b) 安装/更新 sing-box  c) 卸载 Xray  d) 卸载 sing-box  e) 重启已启用核心")
	fmt.Println("反代: f) 安装/更新 Caddy  g) 安装/更新 Nginx  h) 卸载 Caddy  i) 卸载 Nginx")
	switch readLine(r, "选择: ") {
	case "a":
		mustPrintErr(core.InstallOrUpdate("xray", st.Settings.GHProxy))
	case "b":
		mustPrintErr(core.InstallOrUpdate("sing-box", st.Settings.GHProxy))
	case "c":
		if confirmUninstall(r, "xray", nil) {
			mustPrintErr(core.Uninstall("xray"))
		}
	case "d":
		if confirmUninstall(r, "sing-box", nil) {
			mustPrintErr(core.Uninstall("sing-box"))
		}
	case "e":
		restartEnabledCores(st)
	case "f":
		mustPrintErr(proxy.InstallOrUpdate("caddy"))
	case "g":
		mustPrintErr(proxy.InstallOrUpdate("nginx"))
	case "h":
		if confirmUninstall(r, "caddy", st) {
			mustPrintErr(proxy.Uninstall("caddy", st))
		}
	case "i":
		if confirmUninstall(r, "nginx", st) {
			mustPrintErr(proxy.Uninstall("nginx", st))
		}
	}
}

func menuNodes(r *bufio.Reader, st *config.State) {
	fmt.Printf("当前节点数: %d\n", len(st.Nodes))
	for i, n := range st.Nodes {
		sec := n.Security
		if sec == "" {
			sec = n.TLSType
		}
		fmt.Printf("  [%d] %s (%s/%s/%s, %s:%d, sec=%s, enabled=%v)\n",
			i, n.Name, n.Core, n.Protocol, n.Transport, n.Mode, n.Port, emptyDash(sec), n.Enabled)
	}
	fmt.Println("a) 添加节点  d) 删除节点  t) 切换启用状态  g) 重新渲染核心配置")
	switch readLine(r, "选择: ") {
	case "a":
		name := readLine(r, "节点名称: ")
		proto := normalizeProtoInput(readLine(r, "协议 (vless/hysteria2/tuic/anytls/trojan/vmess/shadowsocks): "))
		coreName := strings.ToLower(readLine(r, "核心 (xray/sing-box): "))
		if coreName == "" {
			if proto == "shadowsocks" || proto == "hysteria2" || proto == "tuic" || proto == "anytls" {
				coreName = "sing-box"
			} else {
				coreName = st.Settings.DefaultCore
			}
		}
		if (proto == "hysteria2" || proto == "anytls") && coreName != "sing-box" {
			fmt.Printf("提示: %s 仅支持 sing-box 内核，已自动切换为 sing-box。\n", proto)
			coreName = "sing-box"
		}
		mode := strings.ToLower(readLine(r, "模式 (cdn/direct): "))
		transport := strings.ToLower(readLine(r, "传输 (xhttp/grpc/ws/tcp/udp): "))
		port, _ := strconv.Atoi(readLine(r, "端口: "))
		if st.CheckPortConflict(port, "") {
			fmt.Println("端口已被已启用节点占用。")
			return
		}
		if proto == "hysteria2" && mode == "direct" && port == 443 {
			fmt.Println("提示: 443/udp 常被反代/边缘占用，建议改用独立 UDP 端口（如 10052）。")
		}

		path := readLine(r, "路径/serviceName (留空可自动生成 gRPC): ")
		if proto == "vless" && transport == "grpc" && strings.TrimSpace(path) == "" {
			path = fmt.Sprintf("grpc-%s/Tun", randomHex(6))
			fmt.Printf("已自动生成 gRPC serviceName: %s（Caddy 复用 443 时请对齐该路径）\n", path)
		}

		xhttpMode := ""
		if transport == "xhttp" {
			xhttpMode = readLine(r, "XHTTP 模式(默认 auto): ")
			if xhttpMode == "" {
				xhttpMode = "auto"
			}
		}

		security := strings.ToLower(readLine(r, "安全层 (tls/reality/none, 默认 tls): "))
		if security == "" {
			security = "tls"
		}

		var flow, realityDest, realitySNI, realityPubKey, realityPrivKey, realityShortID, fingerprint string
		if security == "reality" {
			promptFlow := "Flow (TCP 默认 xtls-rprx-vision，XHTTP 默认留空，'-' 清空): "
			rawFlow := readLine(r, promptFlow)
			switch strings.ToLower(strings.TrimSpace(rawFlow)) {
			case "-", "none", "clear", "empty":
				flow = ""
			case "":
				if transport != "xhttp" {
					flow = "xtls-rprx-vision"
				}
			default:
				flow = rawFlow
			}
			realityDest = readLine(r, "Reality Dest (默认 www.microsoft.com:443): ")
			if realityDest == "" {
				realityDest = "www.microsoft.com:443"
			}
			realitySNI = readLine(r, "Reality SNI (默认 www.microsoft.com): ")
			if realitySNI == "" {
				realitySNI = "www.microsoft.com"
			}
			realityPrivKey = readLine(r, "Reality PrivateKey (留空自动生成): ")
			realityPubKey = readLine(r, "Reality PublicKey (留空自动生成): ")
			if realityPrivKey == "" || realityPubKey == "" {
				genPriv, genPub := generateX25519Keypair()
				if realityPrivKey == "" {
					realityPrivKey = genPriv
				}
				if realityPubKey == "" {
					realityPubKey = genPub
				}
				fmt.Printf("已自动生成 Reality 密钥对 -> PublicKey: %s\n", realityPubKey)
			} else {
				realityPrivKey = normalizeX25519PrivateKey(realityPrivKey)
			}
			realityShortID = readLine(r, "Reality ShortID (留空自动生成): ")
			if realityShortID == "" {
				realityShortID = randomHex(4)
				fmt.Printf("已自动生成 ShortID: %s\n", realityShortID)
			}
			fingerprint = readLine(r, "Fingerprint (默认 chrome): ")
			if fingerprint == "" {
				fingerprint = "chrome"
			}
		}

		var acmeEnabled bool
		var acmeDomain, acmeEmail, cfToken string
		if (proto == "hysteria2" || proto == "anytls") && coreName == "sing-box" {
			acmeEnabled = !strings.EqualFold(readLine(r, "启用 sing-box 内置 Cloudflare DNS-01 ACME? (Y/n): "), "n")
			if acmeEnabled {
				defaultDomain := st.Settings.Domain
				if mode == "direct" {
					defaultDomain = ""
				}
				acmeDomain = readLine(r, fmt.Sprintf("ACME 域名 (灰云 DNS only, 默认 %s): ", emptyDash(defaultDomain)))
				if acmeDomain == "" {
					acmeDomain = defaultDomain
				}
				acmeEmail = readLine(r, fmt.Sprintf("ACME 邮箱 (默认 %s): ", emptyDash(st.Settings.ACMEEmail)))
				if acmeEmail == "" {
					acmeEmail = st.Settings.ACMEEmail
				}
				cachedTok := st.LookupCFToken(acmeDomain)
				if cachedTok == "" {
					cachedTok = st.Settings.CFAPIToken
				}
				promptTok := "Cloudflare DNS API Token (留空复用全局设置): "
				if cachedTok != "" {
					promptTok = fmt.Sprintf("Cloudflare DNS API Token (已记忆 %s，回车复用): ", emptyDash(acmeDomain))
				}
				cfToken = readLine(r, promptTok)
				if cfToken == "" {
					cfToken = cachedTok
				} else {
					st.RememberCFToken(acmeDomain, cfToken)
				}
				if acmeDomain == "" || cfToken == "" {
					fmt.Println("警告: 缺少域名或 Cloudflare API Token，ACME 将不会写入运行时配置。")
				}
			}
		}

		pqEnabled := strings.EqualFold(readLine(r, "启用抗量子标记/实验参数? (y/N): "), "y")

		uuidVal := readLine(r, "UUID(留空自动生成): ")
		if uuidVal == "" && (proto == "vless" || proto == "vmess") {
			uuidVal = newUUIDv4()
			fmt.Printf("已自动生成 UUID: %s\n", uuidVal)
		}
		pwd := readLine(r, "密码(留空可自动生成): ")
		if pwd == "" && (proto == "hysteria2" || proto == "trojan" || proto == "anytls") {
			pwd = randomHex(16)
			fmt.Printf("已自动生成密码: %s\n", pwd)
		}

		listen := "127.0.0.1"
		domain := st.Settings.Domain
		if mode == "direct" {
			listen = "::"
			domain = ""
		}

		sniVal := realitySNI
		if acmeEnabled && acmeDomain != "" {
			sniVal = acmeDomain
		}

		node := config.Node{
			ID:                fmt.Sprintf("n-%d", time.Now().Unix()),
			Name:              name,
			Protocol:          proto,
			Core:              coreName,
			Mode:              mode,
			Transport:         transport,
			Enabled:           true,
			Listen:            listen,
			Port:              port,
			Path:              path,
			XHTTPMode:         xhttpMode,
			Domain:            domain,
			SNI:               sniVal,
			Security:          security,
			Flow:              flow,
			RealityDest:       realityDest,
			RealityServerName: realitySNI,
			RealityPrivateKey: realityPrivKey,
			RealityPublicKey:  realityPubKey,
			RealityShortID:    realityShortID,
			Fingerprint:       fingerprint,
			PQEnabled:         pqEnabled,
			UUID:              uuidVal,
			Password:          pwd,
			ACMEEnabled:       acmeEnabled,
			ACMEDomain:        acmeDomain,
			ACMEEmail:         acmeEmail,
			CFAPIToken:        cfToken,
		}
		st.Nodes = append(st.Nodes, node)
		mustPrintErr(st.Save())
		mustPrintErr(nodes.RenderAll(st))
		restartEnabledCores(st)
		mustPrintErr(proxy.Sync(st))
	case "d":
		idx, err := strconv.Atoi(readLine(r, "要删除的节点序号: "))
		if err != nil || idx < 0 || idx >= len(st.Nodes) {
			fmt.Println("序号无效。")
			return
		}
		removed := st.Nodes[idx]
		st.Nodes = append(st.Nodes[:idx], st.Nodes[idx+1:]...)
		mustPrintErr(st.Save())
		mustPrintErr(nodes.RenderAll(st))
		restartEnabledCores(st)
		mustPrintErr(proxy.Sync(st))
		fmt.Printf("已删除节点: %s\n", removed.Name)
	case "t":
		idx, err := strconv.Atoi(readLine(r, "节点序号: "))
		if err == nil && idx >= 0 && idx < len(st.Nodes) {
			st.Nodes[idx].Enabled = !st.Nodes[idx].Enabled
			mustPrintErr(st.Save())
			mustPrintErr(nodes.RenderAll(st))
			restartEnabledCores(st)
			mustPrintErr(proxy.Sync(st))
		}
	case "g":
		mustPrintErr(nodes.RenderAll(st))
		restartEnabledCores(st)
		mustPrintErr(proxy.Sync(st))
	}
}

const (
	decoySiteDir      = "/opt/proxy-mgr/www/decoy"
	repoDecoySiteHTML = "web/decoy-site/index.html"
)

const defaultDecoyHTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Notes &amp; Archive</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 4rem auto; padding: 0 1.25rem; line-height: 1.6; color: #222; }
    h1 { font-size: 1.6rem; margin-bottom: 0.5rem; }
    .meta { color: #666; font-size: 0.9rem; margin-bottom: 2rem; }
  </style>
</head>
<body>
  <h1>Notes &amp; Archive</h1>
  <p class="meta">Updated recently</p>
  <p>Static placeholder page managed by proxy-mgr.</p>
</body>
</html>
`

func ensureDecoySite() (string, error) {
	indexPath := filepath.Join(decoySiteDir, "index.html")
	if _, err := os.Stat(indexPath); err == nil {
		return indexPath, nil
	}
	if err := os.MkdirAll(decoySiteDir, 0o755); err != nil {
		return "", err
	}
	content := []byte(defaultDecoyHTML)
	if data, err := os.ReadFile(repoDecoySiteHTML); err == nil && len(data) > 0 {
		content = data
	}
	if err := os.WriteFile(indexPath, content, 0o644); err != nil {
		return "", err
	}
	return indexPath, nil
}

func renderDecoyHTML(title, subtitle, body string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>%s</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 4rem auto; padding: 0 1.25rem; line-height: 1.6; color: #222; }
    h1 { font-size: 1.6rem; margin-bottom: 0.5rem; }
    .meta { color: #666; font-size: 0.9rem; margin-bottom: 2rem; }
  </style>
</head>
<body>
  <h1>%s</h1>
  <p class="meta">%s</p>
  <p>%s</p>
</body>
</html>
`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(subtitle), html.EscapeString(body))
}

func openInEditor(path string) error {
	editor := strings.TrimSpace(os.Getenv("EDITOR"))
	if editor == "" {
		if _, err := exec.LookPath("nano"); err == nil {
			editor = "nano"
		} else {
			editor = "vi"
		}
	}
	cmd := exec.Command(editor, path)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func menuDecoySite(r *bufio.Reader, st *config.State) {
	indexPath, err := ensureDecoySite()
	if err != nil {
		fmt.Println("初始化静态伪装站失败:", err)
		return
	}
	for {
		info, _ := os.Stat(indexPath)
		modStr := "-"
		sizeStr := "-"
		if info != nil {
			modStr = info.ModTime().Format("2006-01-02 15:04:05")
			sizeStr = fmt.Sprintf("%d B", info.Size())
		}
		fmt.Printf("\n--- 静态伪装站 (%s) ---\n", decoySiteDir)
		fmt.Printf("index.html 大小: %s | 修改时间: %s\n", sizeStr, modStr)
		fmt.Println("a) 快速编辑标题 / 副标题 / 正文")
		fmt.Println("b) 使用编辑器直接编辑 index.html")
		fmt.Println("c) 预览 index.html 内容")
		fmt.Println("d) 恢复默认空壳")
		fmt.Println("0) 返回")

		switch strings.ToLower(readLine(r, "选择: ")) {
		case "a":
			title := readLine(r, "页面标题 (默认 Notes & Archive): ")
			if title == "" {
				title = "Notes & Archive"
			}
			subtitle := readLine(r, "副标题/时间 (默认 Updated recently): ")
			if subtitle == "" {
				subtitle = "Updated recently"
			}
			body := readLine(r, "正文内容 (默认 Static placeholder page managed by proxy-mgr.): ")
			if body == "" {
				body = "Static placeholder page managed by proxy-mgr."
			}
			content := renderDecoyHTML(title, subtitle, body)
			if err := os.WriteFile(indexPath, []byte(content), 0o644); err != nil {
				fmt.Println("写入失败:", err)
			} else {
				fmt.Println("已更新:", indexPath)
			}
		case "b":
			if err := openInEditor(indexPath); err != nil {
				fmt.Println("打开编辑器失败:", err)
			}
		case "c":
			data, err := os.ReadFile(indexPath)
			if err != nil {
				fmt.Println("读取失败:", err)
			} else {
				fmt.Println(string(data))
			}
		case "d":
			if !strings.EqualFold(readLine(r, "确认覆盖为默认空壳? (y/N): "), "y") {
				break
			}
			content := []byte(defaultDecoyHTML)
			if data, err := os.ReadFile(repoDecoySiteHTML); err == nil && len(data) > 0 {
				content = data
			}
			if err := os.WriteFile(indexPath, content, 0o644); err != nil {
				fmt.Println("恢复失败:", err)
			} else {
				fmt.Println("已恢复默认空壳:", indexPath)
			}
		case "0":
			return
		default:
			fmt.Println("无效输入，请重新选择。")
		}
	}
}

func menuProxy(r *bufio.Reader, st *config.State) {
	fmt.Println("a) 切换为 Caddy  b) 切换为 Nginx  c) 预览当前反代配置  d) 编辑静态伪装站")
	switch readLine(r, "选择: ") {
	case "a":
		mustPrintErr(proxy.Switch(st, "caddy"))
	case "b":
		mustPrintErr(proxy.Switch(st, "nginx"))
	case "c":
		if st.Settings.ReverseProxy == "nginx" {
			fmt.Println(proxy.RenderNginx(st))
		} else {
			fmt.Println(proxy.RenderCaddy(st))
		}
	case "d":
		menuDecoySite(r, st)
	}
}

func menuDirect(r *bufio.Reader, st *config.State) {
	port, _ := strconv.Atoi(readLine(r, "检测端口: "))
	fmt.Printf("内部冲突: %v\n", st.CheckPortConflict(port, ""))
	fmt.Println(diag.ListeningSockets())
}

func menuCert(r *bufio.Reader, st *config.State) {
	domain := readLine(r, "域名(默认全局): ")
	if domain == "" {
		domain = st.Settings.Domain
	}
	fmt.Println("a) ACME 申请  b) 触发续期  c) 查看证书有效期  d) 导入 Cloudflare Origin CA")
	switch readLine(r, "选择: ") {
	case "a":
		email := readLine(r, "邮箱: ")
		info, err := cert.IssueACMEStandalone(domain, email)
		if err != nil {
			fmt.Println("失败:", err)
			return
		}
		fmt.Printf("有效=%v 剩余天数=%d\n", info.Valid, info.DaysLeft)
	case "b":
		mustPrintErr(cert.RenewAll())
	case "c":
		certPath := config.CertDir + "/origin.pem"
		keyPath := config.CertDir + "/origin.key"
		if _, err := os.Stat(certPath); err != nil {
			certPath = config.CertDir + "/" + domain + "/fullchain.pem"
			keyPath = config.CertDir + "/" + domain + "/privkey.pem"
		}
		info, err := cert.Inspect(domain, certPath, keyPath)
		if err != nil {
			fmt.Println("失败:", err)
			return
		}
		fmt.Printf("到期=%s 剩余=%d天\n", info.NotAfter.Format(time.RFC3339), info.DaysLeft)
	case "d":
		if err := importOriginCert(r, st, domain); err != nil {
			fmt.Println("导入失败:", err)
			return
		}
		fmt.Println("已导入 Origin CA 证书并尝试同步反代配置。")
	}
}

func importOriginCert(r *bufio.Reader, st *config.State, domain string) error {
	certPEM, err := readPEMInput(r, "证书路径 (留空则直接粘贴 PEM，以空行结束): ", "-----END CERTIFICATE-----")
	if err != nil {
		return err
	}
	keyPEM, err := readPEMInput(r, "私钥路径 (留空则直接粘贴 PEM，以空行或 END PRIVATE KEY 结束): ", "PRIVATE KEY-----")
	if err != nil {
		return err
	}

	if err := os.MkdirAll(config.CertDir, 0o755); err != nil {
		return err
	}
	dstCert := config.CertDir + "/origin.pem"
	dstKey := config.CertDir + "/origin.key"
	if err := os.WriteFile(dstCert, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(dstKey, keyPEM, 0o600); err != nil {
		return err
	}

	// 若 Caddy 目录存在，也同步一份方便 proxy.go 的候选路径命中
	if _, err := os.Stat("/etc/caddy"); err == nil {
		_ = os.MkdirAll("/etc/caddy/certs", 0o755)
		_ = os.WriteFile("/etc/caddy/certs/origin.pem", certPEM, 0o644)
		_ = os.WriteFile("/etc/caddy/certs/origin.key", keyPEM, 0o600)
	}

	if st != nil {
		domain = strings.TrimSpace(domain)
		stateChanged := false
		if domain != "" && strings.TrimSpace(st.Settings.Domain) != domain {
			st.Settings.Domain = domain
			stateChanged = true
		}
		effectiveDomain := strings.TrimSpace(st.Settings.Domain)
		if effectiveDomain != "" {
			for i := range st.Nodes {
				n := &st.Nodes[i]
				if strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") {
					if strings.TrimSpace(n.Domain) == "" {
						n.Domain = effectiveDomain
						stateChanged = true
					}
					if strings.TrimSpace(n.SNI) == "" && !strings.EqualFold(strings.TrimSpace(n.Security), "reality") {
						n.SNI = effectiveDomain
						stateChanged = true
					}
				}
			}
		}
		if stateChanged {
			if err := st.Save(); err != nil {
				return err
			}
			_ = nodes.RenderAll(st)
			restartEnabledCores(st)
		}

		rp := strings.ToLower(strings.TrimSpace(st.Settings.ReverseProxy))
		if rp == "caddy" || rp == "nginx" {
			return proxy.Sync(st)
		}
	}
	return nil
}

func readPEMInput(r *bufio.Reader, prompt, endMarker string) ([]byte, error) {
	src := readLine(r, prompt)
	if src != "" {
		data, err := os.ReadFile(src)
		if err != nil {
			return nil, err
		}
		return data, nil
	}
	var b strings.Builder
	for {
		line, err := r.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			b.WriteString(trimmed)
			b.WriteByte('\n')
		}
		if strings.Contains(trimmed, endMarker) || err != nil {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return nil, fmt.Errorf("未读取到有效 PEM 内容")
	}
	return []byte(out + "\n"), nil
}

func menuSubscription(st *config.State) {
	fmt.Println("--- 分享链接 ---")
	for _, l := range sub.BuildShareLinks(st) {
		fmt.Println(l)
	}
	fmt.Println("--- Clash Meta ---")
	fmt.Println(sub.BuildClashMetaYAML(st))
	if sb, err := sub.BuildSingBoxOutboundJSON(st); err == nil {
		fmt.Println("--- sing-box outbounds ---")
		fmt.Println(sb)
	}
}

func menuBackup(r *bufio.Reader, st *config.State) {
	fmt.Println("a) 手动备份  b) 列出备份  c) 恢复指定备份")
	switch readLine(r, "选择: ") {
	case "a":
		p, err := backup.CreateArchive("manual")
		if err != nil {
			fmt.Println("备份失败:", err)
			return
		}
		fmt.Println("已生成:", p)
	case "b":
		files, err := backup.ListArchives()
		mustPrintErr(err)
		for _, f := range files {
			fmt.Println(f)
		}
	case "c":
		p := readLine(r, "备份文件路径: ")
		if err := backup.RestoreArchive(p); err != nil {
			fmt.Println("错误:", err)
			return
		}
		reloaded, err := config.Load()
		if err != nil {
			fmt.Println("重新加载状态失败:", err)
			return
		}
		*st = *reloaded
		mustPrintErr(nodes.RenderAll(st))
		restartEnabledCores(st)
		mustPrintErr(proxy.Sync(st))
	}
}

func menuDiagnostics(r *bufio.Reader, st *config.State) {
	for {
		fmt.Println("\n--- 诊断与维护 ---")
		fmt.Println("1. 核心/反代/证书总览")
		fmt.Println("2. 网络检查与 DNS 修复 (含 DNS64 切换)")
		fmt.Println("3. 端口监听与 ACME 巡检")
		fmt.Println("4. 查看服务日志")
		fmt.Println("0. 返回主菜单")

		switch readLine(r, "选择: ") {
		case "1":
			fmt.Println(diag.CheckXray())
			fmt.Println(diag.CheckSingBox())
			fmt.Println(diag.CheckProxy(st.Settings.ReverseProxy))
			fmt.Println(diag.CheckOriginCert())
		case "2":
			menuNetworkRepair(r)
		case "3":
			fmt.Println(diag.ListeningSockets())
			fmt.Println(diag.CheckACMEHealth())
		case "4":
			unit := readLine(r, "查看日志单元(默认 proxy-mgr-singbox.service): ")
			if unit == "" {
				unit = "proxy-mgr-singbox.service"
			}
			fmt.Println(diag.TailUnitLogs(unit, 40))
		case "0":
			return
		default:
			fmt.Println("无效输入，请重新选择。")
		}
	}
}

func menuNetworkRepair(r *bufio.Reader) {
	fmt.Println("\n--- 网络检查与 DNS 修复 ---")
	fmt.Println(diag.InspectResolvConf())
	fmt.Println(diag.ProbeEgress())
	fmt.Println("a) 自动补齐 Cloudflare + Google 公共 DNS (IPv4 & IPv6)")
	fmt.Println("b) 启用 DNS64 (清空冲突 DNS，适合 IPv6-only VPS)")
	fmt.Println("c) 仅重新探测出口与 MTU")
	fmt.Println("0) 返回")

	switch strings.ToLower(readLine(r, "选择: ")) {
	case "a":
		mustPrintErr(diag.RepairDNS(false))
		fmt.Println(diag.InspectResolvConf())
	case "b":
		if strings.EqualFold(readLine(r, "确认清空冲突 DNS 并切换为 DNS64? (y/N): "), "y") {
			mustPrintErr(diag.RepairDNS(true))
			fmt.Println(diag.InspectResolvConf())
			restartEnabledCoresByUnit("proxy-mgr-singbox.service")
		}
	case "c":
		fmt.Println(diag.ProbeEgress())
	}
}

func restartEnabledCoresByUnit(unit string) {
	if strings.EqualFold(readLine(bufio.NewReader(os.Stdin), "是否顺便重启 "+unit+"? (y/N): "), "y") {
		restartUnitIfActive(unit)
	}
}

func menuSettings(r *bufio.Reader, st *config.State) bool {
	for {
		fmt.Printf("\n--- 系统设置 ---\n")
		fmt.Printf("a) 主域名 (当前: %s)\n", emptyDash(st.Settings.Domain))
		fmt.Printf("b) 全局 ACME 邮箱 (当前: %s)\n", emptyDash(st.Settings.ACMEEmail))
		fmt.Printf("c) 全局 Cloudflare DNS API Token (当前: %s)\n", maskSecret(st.Settings.CFAPIToken))
		fmt.Printf("d) GitHub 加速前缀 (当前: %s)\n", emptyDash(st.Settings.GHProxy))
		fmt.Println("e) 升级管理器到 latest")
		fmt.Println("f) 彻底卸载程式及清空数据 (Xray/sing-box/Caddy/Nginx/数据)")
		fmt.Println("0) 返回主菜单")

		switch readLine(r, "选择: ") {
		case "a":
			domain := readLine(r, "输入主域名 ('-' 清空，回车取消): ")
			if domain == "-" {
				st.Settings.Domain = ""
				mustPrintErr(st.Save())
			} else if domain != "" {
				st.Settings.Domain = domain
				mustPrintErr(st.Save())
			}
		case "b":
			email := readLine(r, "输入全局 ACME 邮箱 ('-' 清空，回车取消): ")
			if email == "-" {
				st.Settings.ACMEEmail = ""
				mustPrintErr(st.Save())
			} else if email != "" {
				st.Settings.ACMEEmail = email
				mustPrintErr(st.Save())
			}
		case "c":
			tok := readLine(r, "输入全局 Cloudflare DNS API Token ('-' 清空，回车取消): ")
			if tok == "-" {
				st.Settings.CFAPIToken = ""
				mustPrintErr(st.Save())
			} else if tok != "" {
				st.Settings.CFAPIToken = tok
				if st.Settings.Domain != "" {
					st.RememberCFToken(st.Settings.Domain, tok)
				}
				mustPrintErr(st.Save())
			}
		case "d":
			gh := readLine(r, "输入 GitHub 加速前缀 ('-' 清空，回车取消): ")
			if gh == "-" {
				st.Settings.GHProxy = ""
				mustPrintErr(st.Save())
			} else if gh != "" {
				st.Settings.GHProxy = gh
				mustPrintErr(st.Save())
			}
		case "e":
			if strings.EqualFold(readLine(r, "升级管理器到 latest? (y/N): "), "y") {
				cmdStr := fmt.Sprintf("curl -fsSL \"https://raw.githubusercontent.com/momoxyw/XS-SERVER-MANAGER/main/scripts/install.sh?t=%d\" -o /tmp/pmgr-up.sh && tr -d '\\r' < /tmp/pmgr-up.sh > /tmp/pmgr-up.lf.sh && mv /tmp/pmgr-up.lf.sh /tmp/pmgr-up.sh && GH_PROXY=%q bash /tmp/pmgr-up.sh", time.Now().Unix(), st.Settings.GHProxy)
				if err := exec.Command("bash", "-c", cmdStr).Run(); err != nil {
					fmt.Println("升级失败:", err)
				}
			}
		case "f":
			fmt.Println("\n[危险] 将停止并卸载 Xray/sing-box/Caddy/Nginx 及遗留服务，并彻底删除 /opt/proxy-mgr 全部数据。")
			if readLine(r, "确认彻底删除请完整输入 DELETE: ") != "DELETE" {
				fmt.Println("已取消。")
				break
			}
			if err := core.PurgeAll(); err != nil {
				fmt.Printf("清理完成但有告警: %v\n", err)
			} else {
				fmt.Println("已彻底卸载程式并清空全部数据。")
			}
			return true
		case "0":
			return false
		default:
			fmt.Println("无效输入，请重新选择。")
		}
	}
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func readLine(r *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	s, _ := r.ReadString('\n')
	return strings.TrimSpace(s)
}

func mustPrintErr(err error) {
	if err != nil {
		fmt.Println("错误:", err)
	}
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
