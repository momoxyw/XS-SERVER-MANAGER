package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

var Version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "daemon" {
		runDaemon()
		return
	}

	reader := bufio.NewReader(os.Stdin)
	for {
		printMenu()
		fmt.Print("请选择 [0-9]: ")
		input, _ := reader.ReadString('\n')
		switch strings.TrimSpace(input) {
		case "1":
			menuCore(reader)
		case "2":
			menuNodes(reader)
		case "3":
			menuProxy(reader)
		case "4":
			menuDirect(reader)
		case "5":
			menuCert(reader)
		case "6":
			menuSubscription(reader)
		case "7":
			menuBackup(reader)
		case "8":
			menuDiagnostics(reader)
		case "9":
			menuSettings(reader)
		case "0":
			fmt.Println("已退出。")
			return
		default:
			fmt.Println("无效输入，请重新选择。")
		}
	}
}

func printMenu() {
	fmt.Printf("\n=== Proxy Manager (%s) ===\n", Version)
	fmt.Println("1. 核心管理 (Xray / sing-box)")
	fmt.Println("2. 协议与节点管理")
	fmt.Println("3. CDN 与反向代理 (Caddy / Nginx)")
	fmt.Println("4. 直连入口管理 (TCP / UDP / IPv4 / IPv6 / 防火墙)")
	fmt.Println("5. TLS 证书管理 (Origin CA / ACME)")
	fmt.Println("6. 分享与订阅 (URI / QR / sing-box / Clash Meta)")
	fmt.Println("7. 备份与恢复")
	fmt.Println("8. 诊断与维护")
	fmt.Println("9. 系统设置")
	fmt.Println("0. 退出")
}

func runDaemon() {
	// TODO: 定时证书到期检查、自动备份、核心心跳探测
	select {}
}

func menuCore(r *bufio.Reader)        { fmt.Println("[1] 核心管理: 安装/更新/卸载/状态") }
func menuNodes(r *bufio.Reader)       { fmt.Println("[2] 协议与节点管理: VLESS/VMess/Trojan/SS/AnyTLS/Hy2/TUIC/ShadowTLS/Naive") }
func menuProxy(r *bufio.Reader)       { fmt.Println("[3] CDN 与反代: CF域名/Caddy/Nginx/切换/路由/连通性") }
func menuDirect(r *bufio.Reader)      { fmt.Println("[4] 直连入口: TCP/UDP/双栈/防火墙/端口冲突") }
func menuCert(r *bufio.Reader)        { fmt.Println("[5] 证书管理: Origin CA/ACME/续期/TLS检查") }
func menuSubscription(r *bufio.Reader){ fmt.Println("[6] 分享与订阅: VLESS/QR/sing-box/Clash Meta/订阅管理") }
func menuBackup(r *bufio.Reader)      { fmt.Println("[7] 备份与恢复: 自动/手动/恢复/迁移包") }
func menuDiagnostics(r *bufio.Reader) { fmt.Println("[8] 诊断与维护: 核心自检/反代校验/CDN/TCP-UDP/日志") }
func menuSettings(r *bufio.Reader)    { fmt.Println("[9] 系统设置: 域名端口/默认核心/反代/安全策略/升级") }
