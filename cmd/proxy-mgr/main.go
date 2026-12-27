package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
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

	reader := bufio.NewReader(os.Stdin)
	for {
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
					flow = "xtls-
