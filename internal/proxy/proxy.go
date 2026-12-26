package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

const (
	caddyFilePath = "/etc/caddy/Caddyfile"
	nginxConfPath = "/etc/nginx/conf.d/proxy-mgr.conf"
)

var tlsDirectiveRe = regexp.MustCompile(`(?m)^\s*tls\s+\S+\s+\S+\s*$`)

func normalizeProxyPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	p = strings.TrimRight(p, "*")
	return strings.TrimRight(p, "/")
}

func caddyMatcherName(prefix, path, suffix string) string {
	raw := prefix + "_" + path + "_" + suffix
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		return "route"
	}
	return name
}

func extractExistingTLSDirective(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	m := tlsDirectiveRe.FindString(string(data))
	return strings.TrimSpace(m)
}

func findOriginCertPair() (certFile, keyFile string) {
	candidates := [][2]string{
		{"/etc/caddy/certs/origin.pem", "/etc/caddy/certs/origin.key"},
		{filepath.Join(config.CertDir, "origin.pem"), filepath.Join(config.CertDir, "origin.key")},
		{filepath.Join(config.CertDir, "fullchain.pem"), filepath.Join(config.CertDir, "privkey.pem")},
	}
	for _, pair := range candidates {
		if _, err1 := os.Stat(pair[0]); err1 == nil {
			if _, err2 := os.Stat(pair[1]); err2 == nil {
				return pair[0], pair[1]
			}
		}
	}
	return "", ""
}

func findNginxCertPair(domain string) (certFile, keyFile string) {
	if certFile, keyFile := findOriginCertPair(); certFile != "" && keyFile != "" {
		return certFile, keyFile
	}
	if domain != "" {
		domainCert := filepath.Join(config.CertDir, domain, "fullchain.pem")
		domainKey := filepath.Join(config.CertDir, domain, "privkey.pem")
		if _, err1 := os.Stat(domainCert); err1 == nil {
			if _, err2 := os.Stat(domainKey); err2 == nil {
				return domainCert, domainKey
			}
		}
	}
	return filepath.Join(config.CertDir, "fullchain.pem"), filepath.Join(config.CertDir, "privkey.pem")
}

func extractTLSKeyPathFromCaddy(rendered, existingTLSDirective string) string {
	line := strings.TrimSpace(existingTLSDirective)
	if line == "" {
		line = extractExistingTLSDirective(caddyFilePath)
	}
	if line == "" {
		m := tlsDirectiveRe.FindString(rendered)
		line = strings.TrimSpace(m)
	}
	fields := strings.Fields(line)
	if len(fields) >= 3 && fields[0] == "tls" {
		return fields[2]
	}
	return ""
}

func extractTLSKeyPathFromNginx(rendered string) string {
	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ssl_certificate_key ") {
			p := strings.TrimSuffix(strings.TrimPrefix(trimmed, "ssl_certificate_key "), ";")
			return strings.TrimSpace(p)
		}
	}
	return ""
}

// verifyKeyReadable 检查私钥文件存在、为常规文件、非空且当前进程可读，并提示过宽权限。
func verifyKeyReadable(keyPath string) error {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		return fmt.Errorf("私钥不可访问 (%s): %w", keyPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("私钥路径是目录而不是文件: %s", keyPath)
	}
	if info.Size() == 0 {
		return fmt.Errorf("私钥文件为空: %s", keyPath)
	}
	f, err := os.Open(keyPath)
	if err != nil {
		return fmt.Errorf("私钥无读取权限 (%s，建议检查 chmod 600/640 与属主): %w", keyPath, err)
	}
	_ = f.Close()

	mode := info.Mode().Perm()
	if mode&0o004 != 0 {
		fmt.Printf("警告: 私钥 %s 权限为 %04o（其他用户可读），建议改为 0600 或交由反代用户组 0640\n", keyPath, mode)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func backupFile(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = os.MkdirAll(config.BackupDir, 0o755)
	base := filepath.Base(path)
	bakPath := filepath.Join(config.BackupDir, fmt.Sprintf("%s.bak.%d", base, time.Now().Unix()))
	return writeFileAtomic(bakPath, data, 0o600)
}

// RenderCaddy 渲染 Caddyfile；若 certDir 下存在证书或原 Caddyfile 有 tls 指令，则自动保留 Origin CA / 自签证书配置。
func RenderCaddy(s *config.State) string {
	return renderCaddyWithTLS(s, "")
}

func renderCaddyWithTLS(s *config.State, existingTLSDirective string) string {
	var b strings.Builder
	domain := ":443"
	if s != nil {
		if d := strings.TrimSpace(s.Settings.Domain); d != "" {
			domain = d
		}
	}
	fmt.Fprintf(&b, "%s {\n", domain)

	tlsLine := strings.TrimSpace(existingTLSDirective)
	if tlsLine == "" {
		if certFile, keyFile := findOriginCertPair(); certFile != "" && keyFile != "" {
			tlsLine = fmt.Sprintf("tls %s %s", certFile, keyFile)
		}
	}
	if tlsLine != "" {
		fmt.Fprintf(&b, "\t%s\n", tlsLine)
	}

	if s != nil {
		seen := make(map[string]struct{})
		for _, n := range s.Nodes {
			if !n.Enabled || !strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") || n.Port <= 0 {
				continue
			}
			path := normalizeProxyPath(n.Path)
			if path == "" {
				continue
			}
			transport := strings.ToLower(strings.TrimSpace(n.Transport))
			key := fmt.Sprintf("%s|%s|%d", transport, path, n.Port)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			matcher := caddyMatcherName(transport, path, fmt.Sprintf("%d", n.Port))
			switch transport {
			case "grpc":
				svc := strings.Trim(path, "/")
				fmt.Fprintf(&b, "\t@%s path /%s /%s/*\n\thandle @%s {\n\t\treverse_proxy h2c://127.0.0.1:%d\n\t}\n",
					matcher, svc, svc, matcher, n.Port)
			case "xhttp":
				fmt.Fprintf(&b, "\t@%s path %s %s/*\n\thandle @%s {\n\t\treverse_proxy h2c://127.0.0.1:%d\n\t}\n",
					matcher, path, path, matcher, n.Port)
			case "ws":
				fmt.Fprintf(&b, "\t@%s path %s %s/*\n\thandle @%s {\n\t\treverse_proxy 127.0.0.1:%d\n\t}\n",
					matcher, path, path, matcher, n.Port)
			}
		}
	}
	fmt.Fprintf(&b, "\thandle {\n\t\trespond \"Not Found\" 404\n\t}\n}\n")
	return b.String()
}

func RenderNginx(s *config.State) string {
	var b strings.Builder
	domain := ""
	if s != nil {
		domain = strings.TrimSpace(s.Settings.Domain)
	}
	certFile, keyFile := findNginxCertPair(domain)

	fmt.Fprintf(&b, "server {\n\tlisten 443 ssl http2;\n\tlisten [::]:443 ssl http2;\n\tserver_name %s;\n\n", domain)
	fmt.Fprintf(&b, "\tssl_certificate %s;\n\tssl_certificate_key %s;\n\n", certFile, keyFile)

	if s != nil {
		seen := make(map[string]struct{})
		for _, n := range s.Nodes {
			if !n.Enabled || !strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") || n.Port <= 0 {
				continue
			}
			path := normalizeProxyPath(n.Path)
			if path == "" {
				continue
			}
			transport := strings.ToLower(strings.TrimSpace(n.Transport))
			key := fmt.Sprintf("%s|%s|%d", transport, path, n.Port)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			switch transport {
			case "grpc":
				fmt.Fprintf(&b, "\tlocation /%s {\n\t\tgrpc_pass grpc://127.0.0.1:%d;\n\t}\n\n",
					strings.Trim(path, "/"), n.Port)
			case "xhttp":
				fmt.Fprintf(&b, "\tlocation %s {\n\t\tproxy_pass http://127.0.0.1:%d;\n\t\tproxy_http_version 1.1;\n\t\tproxy_buffering off;\n\t\tproxy_request_buffering off;\n\t\tproxy_set_header Host $host;\n\t}\n\n",
					path, n.Port)
			case "ws":
				fmt.Fprintf(&b, "\tlocation %s {\n\t\tproxy_pass http://127.0.0.1:%d;\n\t\tproxy_http_version 1.1;\n\t\tproxy_set_header Upgrade $http_upgrade;\n\t\tproxy_set_header Connection \"upgrade\";\n\t\tproxy_set_header Host $host;\n\t}\n\n",
					path, n.Port)
			}
		}
	}
	b.WriteString("}\n")
	return b.String()
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s 失败: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func reloadOrRestart(unit string) error {
	if err := runCmd("systemctl", "reload", unit); err == nil {
		return nil
	}
	return runCmd("systemctl", "restart", unit)
}

func UnitStatus(target string) string {
	target = strings.ToLower(strings.TrimSpace(target))
	if _, err := exec.LookPath(target); err != nil {
		return "未安装"
	}
	if exec.Command("systemctl", "is-active", "--quiet", target).Run() == nil {
		return "运行中"
	}
	return "已安装(未运行)"
}

func hasApt() bool {
	_, err := exec.LookPath("apt-get")
	return err == nil
}

func InstallOrUpdate(target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "nginx":
		if !hasApt() {
			return fmt.Errorf("当前系统不支持自动安装 nginx（仅实现 apt-get）")
		}
		if err := runCmd("apt-get", "update"); err != nil {
			return err
		}
		if err := runCmd("DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "nginx"); err != nil {
			// runCmd 不会解析环境变量前缀，改用 env 包装
			return fmt.Errorf("安装 nginx 失败: %w", err)
		}
		return nil
	case "caddy":
		if !hasApt() {
			return fmt.Errorf("当前系统不支持自动安装 caddy（仅实现 apt-get）")
		}
		script := `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
apt-get update
apt-get install -y caddy`
		return runCmd("bash", "-c", script)
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
}

func Uninstall(target string, s *config.State) error {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "caddy", "nginx":
		_ = exec.Command("systemctl", "disable", "--now", target).Run()
		if hasApt() {
			_ = runCmd("bash", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get remove -y %s", target))
		}
		if s != nil && strings.EqualFold(strings.TrimSpace(s.Settings.ReverseProxy), target) {
			s.Settings.ReverseProxy = "none"
			return s.Save()
		}
		return nil
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
}

func applyTarget(s *config.State, target string, switchUnits bool) error {
	if s == nil {
		return fmt.Errorf("状态为空")
	}
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "caddy":
		oldData, readErr := os.ReadFile(caddyFilePath)
		hadOld := readErr == nil
		existingTLS := extractExistingTLSDirective(caddyFilePath)
		_ = backupFile(caddyFilePath)

		rendered := renderCaddyWithTLS(s, existingTLS)
		if keyPath := extractTLSKeyPathFromCaddy(rendered, existingTLS); keyPath != "" {
			if err := verifyKeyReadable(keyPath); err != nil {
				return err
			}
		}
		if err := writeFileAtomic(caddyFilePath, []byte(rendered), 0o644); err != nil {
			return fmt.Errorf("写入 Caddyfile 失败: %w", err)
		}
		if err := runCmd("caddy", "validate", "--config", caddyFilePath, "--adapter", "caddyfile"); err != nil {
			if hadOld {
				_ = writeFileAtomic(caddyFilePath, oldData, 0o644)
				_ = reloadOrRestart("caddy")
			}
			return fmt.Errorf("Caddyfile 校验失败（已回滚）: %w", err)
		}
		if switchUnits {
			_ = exec.Command("systemctl", "disable", "--now", "nginx").Run()
			if err := runCmd("systemctl", "enable", "--now", "caddy"); err != nil {
				return err
			}
		}
		return reloadOrRestart("caddy")
	case "nginx":
		oldData, readErr := os.ReadFile(nginxConfPath)
		hadOld := readErr == nil
		_ = backupFile(nginxConfPath)

		rendered := RenderNginx(s)
		if keyPath := extractTLSKeyPathFromNginx(rendered); keyPath != "" {
			if err := verifyKeyReadable(keyPath); err != nil {
				return err
			}
		}
		if err := writeFileAtomic(nginxConfPath, []byte(rendered), 0o644); err != nil {
			return fmt.Errorf("写入 Nginx 配置失败: %w", err)
		}
		if err := runCmd("nginx", "-t"); err != nil {
			if hadOld {
				_ = writeFileAtomic(nginxConfPath, oldData, 0o644)
				_ = reloadOrRestart("nginx")
			}
			return fmt.Errorf("Nginx 配置校验失败（已回滚）: %w", err)
		}
		if switchUnits {
			_ = exec.Command("systemctl", "disable", "--now", "caddy").Run()
			if err := runCmd("systemctl", "enable", "--now", "nginx"); err != nil {
				return err
			}
		}
		return reloadOrRestart("nginx")
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
}

// Sync 按当前已启用的反代设置重新渲染、校验并重载配置（不重复启停互斥服务）。
func Sync(s *config.State) error {
	if s == nil {
		return fmt.Errorf("状态为空")
	}
	target := strings.ToLower(strings.TrimSpace(s.Settings.ReverseProxy))
	if target == "" || target == "none" {
		return nil
	}
	return applyTarget(s, target, false)
}

// Switch 一键切换反代 (caddy | nginx)
func Switch(s *config.State, target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if err := applyTarget(s, target, true); err != nil {
		return err
	}
	s.Settings.ReverseProxy = target
	return s.Save()
}
