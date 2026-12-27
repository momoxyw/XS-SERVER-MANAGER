package diag

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

var (
	DefaultPublicDNS = []string{
		"1.1.1.1",
		"1.0.0.1",
		"8.8.8.8",
		"8.8.4.4",
		"2606:4700:4700::1111",
		"2606:4700:4700::1001",
		"2001:4860:4860::8888",
		"2001:4860:4860::8844",
	}

	// 常见公共 DNS64 解析器（用于 IPv6-only VPS 访问 IPv4-only 目标；启用时会清空冲突 DNS）
	DefaultDNS64Resolvers = []string{
		"2606:4700:4700::64",
		"2606:4700:4700::6400",
		"2a01:4f8:c2c:123f::1",
	}
)

func CheckXray() string {
	bin := filepath.Join(config.BinDir, "xray")
	cfg := filepath.Join(config.RuntimeDir, "xray.json")
	return runCheck(bin, "run", "-test", "-c", cfg)
}

func CheckSingBox() string {
	bin := filepath.Join(config.BinDir, "sing-box")
	cfg := filepath.Join(config.RuntimeDir, "singbox.json")
	return runCheck(bin, "check", "-c", cfg)
}

func CheckProxy(kind string) string {
	switch kind {
	case "caddy":
		return runCheck("caddy", "validate", "--config", "/etc/caddy/Caddyfile")
	case "nginx":
		return runCheck("nginx", "-t")
	default:
		return "未知反代类型: " + kind
	}
}

func CheckOriginCert() string {
	candidates := [][2]string{
		{"/etc/caddy/certs/origin.pem", "/etc/caddy/certs/origin.key"},
		{filepath.Join(config.CertDir, "origin.pem"), filepath.Join(config.CertDir, "origin.key")},
	}

	var certPath, keyPath string
	for _, pair := range candidates {
		_, errC := os.Stat(pair[0])
		_, errK := os.Stat(pair[1])
		if errC == nil || errK == nil {
			certPath, keyPath = pair[0], pair[1]
			break
		}
	}
	if certPath == "" && keyPath == "" {
		return "[SKIP] Origin CA 证书检查: 未找到 origin.pem / origin.key"
	}

	var lines []string
	hasFail := false

	certData, err := os.ReadFile(certPath)
	if err != nil {
		hasFail = true
		lines = append(lines, fmt.Sprintf("证书读取失败 (%s): %v", certPath, err))
	} else {
		certInfo, modeErr := inspectFileMode(certPath)
		block, _ := pem.Decode(certData)
		if block == nil {
			hasFail = true
			lines = append(lines, fmt.Sprintf("证书 PEM 解析失败 (%s, %s)", certPath, certInfo))
		} else if x509Cert, err := x509.ParseCertificate(block.Bytes); err != nil {
			hasFail = true
			lines = append(lines, fmt.Sprintf("证书 X.509 解析失败 (%s, %s): %v", certPath, certInfo, err))
		} else {
			daysLeft := int(time.Until(x509Cert.NotAfter).Hours() / 24)
			status := "正常"
			if time.Now().After(x509Cert.NotAfter) {
				hasFail = true
				status = "已过期"
			} else if daysLeft <= 30 {
				status = "即将到期"
			}
			line := fmt.Sprintf("证书 %s (%s): 到期=%s, 剩余=%d天 [%s]",
				certPath, certInfo, x509Cert.NotAfter.Format(time.RFC3339), daysLeft, status)
			if modeErr != nil {
				line += " (" + modeErr.Error() + ")"
			}
			lines = append(lines, line)
		}
	}

	keyInfo, keyErr := os.Stat(keyPath)
	if keyErr != nil {
		hasFail = true
		lines = append(lines, fmt.Sprintf("私钥状态失败 (%s): %v", keyPath, keyErr))
	} else {
		perm := keyInfo.Mode().Perm()
		keyMsg := fmt.Sprintf("私钥 %s: 权限=%04o, 大小=%dB", keyPath, perm, keyInfo.Size())
		if keyInfo.Size() == 0 {
			hasFail = true
			keyMsg += " [空文件]"
		}
		if f, err := os.Open(keyPath); err != nil {
			hasFail = true
			keyMsg += fmt.Sprintf(" [不可读: %v]", err)
		} else {
			_ = f.Close()
			keyMsg += " [可读]"
		}
		if perm&0o004 != 0 {
			keyMsg += " [警告: 其他用户可读，建议 0600/0640]"
		}
		lines = append(lines, keyMsg)
	}

	prefix := "[OK]"
	if hasFail {
		prefix = "[FAIL]"
	}
	return prefix + " Origin CA 证书检查\n" + strings.Join(lines, "\n")
}

func inspectFileMode(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "权限未知", err
	}
	perm := info.Mode().Perm()
	desc := fmt.Sprintf("权限=%04o", perm)
	if f, err := os.Open(path); err != nil {
		return desc + ", 不可读", err
	} else {
		_ = f.Close()
	}
	return desc + ", 可读", nil
}

func ListeningSockets() string {
	if _, err := exec.LookPath("ss"); err == nil {
		return runCheck("ss", "-tulnp")
	}
	return "未安装 ss 命令"
}

func TailUnitLogs(unit string, lines int) string {
	if lines <= 0 || lines > 500 {
		lines = 50
	}
	return runCheck("journalctl", "-u", unit, "-n", fmt.Sprintf("%d", lines), "--no-pager")
}

func InspectResolvConf() string {
	const path = "/etc/resolv.conf"
	var b strings.Builder

	if fi, err := os.Lstat(path); err != nil {
		fmt.Fprintf(&b, "resolv.conf: 读取失败 (%v)\n", err)
	} else {
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(path)
			fmt.Fprintf(&b, "resolv.conf: 软链接 -> %s\n", target)
		} else {
			fmt.Fprintf(&b, "resolv.conf: 普通文件 (mode=%s)\n", fi.Mode().Perm())
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(&b, "内容读取失败: %v\n", err)
		return b.String()
	}

	var ns []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ns = append(ns, fields[1])
		}
	}
	if len(ns) == 0 {
		b.WriteString("当前 nameserver: (空)\n")
	} else {
		fmt.Fprintf(&b, "当前 nameserver: %s\n", strings.Join(ns, ", "))
	}
	return b.String()
}

func ProbeEgress() string {
	var b strings.Builder
	probes := []struct {
		label string
		args  []string
	}{
		{"IPv4 LE", []string{"-4", "-I", "--max-time", "8", "https://acme-v02.api.letsencrypt.org/directory"}},
		{"IPv6 LE", []string{"-6", "-I", "--max-time", "8", "https://acme-v02.api.letsencrypt.org/directory"}},
		{"IPv6 CF DNS", []string{"-6", "-sS", "--max-time", "5", "https://1.1.1.1/cdn-cgi/trace"}},
	}

	for _, p := range probes {
		out, err := exec.Command("curl", p.args...).CombinedOutput()
		firstLine := ""
		for _, l := range strings.Split(string(out), "\n") {
			l = strings.TrimSpace(l)
			if l != "" {
				firstLine = l
				break
			}
		}
		if err != nil {
			fmt.Fprintf(&b, "[%s] 失败: %v (%s)\n", p.label, err, firstLine)
		} else {
			fmt.Fprintf(&b, "[%s] OK: %s\n", p.label, firstLine)
		}
	}

	if out, err := exec.Command("ping", "-6", "-M", "do", "-s", "1200", "-c", "2", "-W", "3", "acme-v02.api.letsencrypt.org").CombinedOutput(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, "packet loss") || strings.Contains(l, "rtt ") {
				fmt.Fprintf(&b, "[IPv6 MTU 1200] %s\n", strings.TrimSpace(l))
			}
		}
	} else {
		fmt.Fprintf(&b, "[IPv6 MTU 1200] 探测失败: %v\n", err)
	}
	return strings.TrimSpace(b.String())
}

func CheckACMEHealth() string {
	out, err := exec.Command("journalctl", "-u", "proxy-mgr-singbox.service", "-n", "120", "--no-pager").CombinedOutput()
	if err != nil {
		return fmt.Sprintf("ACME 日志检查跳过: %v", err)
	}
	var hits []string
	for _, line := range strings.Split(string(out), "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "client.timeout") || strings.Contains(low, "could not get certificate") || strings.Contains(low, "acme") {
			hits = append(hits, strings.TrimSpace(line))
		}
	}
	if len(hits) == 0 {
		return "sing-box ACME 状态: 近 120 行日志无明显超时或签发报错"
	}
	if len(hits) > 6 {
		hits = hits[len(hits)-6:]
	}
	return "sing-box ACME 近期记录:\n" + strings.Join(hits, "\n")
}

// RepairDNS 修复 /etc/resolv.conf：
// - useDNS64=true 时清空原有冲突 nameserver，仅写入 DNS64 解析器（适合 IPv6-only VPS）
// - useDNS64=false 时保留现有项并补齐 Cloudflare/Google IPv4+IPv6 公共 DNS
func RepairDNS(useDNS64 bool) error {
	const path = "/etc/resolv.conf"

	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("/etc/resolv.conf 为软链接（可能由 systemd-resolved 托管），请先确认接管方式后再修改")
	}

	backupPath := fmt.Sprintf("/etc/resolv.conf.pmgr.bak.%d", time.Now().Unix())
	if raw, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(backupPath, raw, 0o644)
	}

	var servers []string
	seen := map[string]struct{}{}
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			servers = append(servers, ip)
		}
	}

	if useDNS64 {
		for _, ip := range DefaultDNS64Resolvers {
			add(ip)
		}
	} else {
		if raw, err := os.ReadFile(path); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == "nameserver" {
					add(fields[1])
				}
			}
		}
		for _, ip := range DefaultPublicDNS {
			add(ip)
		}
	}

	var b strings.Builder
	b.WriteString("# Managed by proxy-mgr\n")
	if useDNS64 {
		b.WriteString("# Mode: DNS64 (conflicting nameservers cleared for IPv6-only)\n")
	} else {
		b.WriteString("# Mode: Cloudflare + Google public DNS (IPv4 & IPv6)\n")
	}
	for _, ip := range servers {
		fmt.Fprintf(&b, "nameserver %s\n", ip)
	}

	_ = exec.Command("chattr", "-i", path).Run()
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w（备份位于 %s）", path, err, backupPath)
	}
	return nil
}

func runCheck(name string, args ...string) string {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Sprintf("[SKIP] 未找到 %s", name)
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	trimmed := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Sprintf("[FAIL] %s: %v\n%s", name, err, trimmed)
	}
	if trimmed == "" {
		return fmt.Sprintf("[OK] %s", name)
	}
	return fmt.Sprintf("[OK] %s\n%s", name, trimmed)
}
