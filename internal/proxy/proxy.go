package proxy

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

const (
	caddyFilePath = "/etc/caddy/Caddyfile"
	nginxConfPath = "/etc/nginx/conf.d/proxy-mgr.conf"
	caddyUnitPath = "/etc/systemd/system/caddy.service"
	caddyBinPath  = "/usr/local/bin/caddy"
)

var tlsDirectiveRe = regexp.MustCompile(`(?m)^\s*tls\s+\S+\s+\S+\s*$`)

type LegacyFinding struct {
	Kind string // binary | unit | dropin | config | masked
	Path string
	Note string
}

type LegacyAction string

const (
	LegacyKeep  LegacyAction = "keep"
	LegacyClean LegacyAction = "clean"
	LegacyAbort LegacyAction = "abort"
)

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
	b.WriteString("{\n\tauto_https disable_redirects\n}\n\n")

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
	fmt.Fprintf(&b, "\thandle {\n\t\troot * /opt/proxy-mgr/www/decoy\n\t\tfile_server\n\t}\n}\n")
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

func runCmdStream(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{}, 2)
	copyLines := func(r io.Reader, prefix string) {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			fmt.Printf("%s%s\n", prefix, scanner.Text())
		}
		done <- struct{}{}
	}
	go copyLines(stdout, "")
	go copyLines(stderr, "[stderr] ")
	<-done
	<-done
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%s %s 失败: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func isUnitMasked(unit string) bool {
	out, err := exec.Command("systemctl", "is-enabled", unit).CombinedOutput()
	if err == nil {
		return false
	}
	return strings.Contains(string(out), "masked")
}

func isSymlinkToDevNull(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false
	}
	target, err := os.Readlink(path)
	return err == nil && target == "/dev/null"
}

func ensureCaddyUnit(binPath string) error {
	if isUnitMasked("caddy.service") || isSymlinkToDevNull(caddyUnitPath) {
		_ = exec.Command("systemctl", "unmask", "caddy.service").Run()
		if isSymlinkToDevNull(caddyUnitPath) {
			_ = os.Remove(caddyUnitPath)
		}
	}
	if _, err := os.Stat(caddyUnitPath); err != nil {
		unit := fmt.Sprintf(`[Unit]
Description=Caddy
After=network.target

[Service]
User=root
Group=root
ExecStart=%s run --environ --config %s
ExecReload=%s reload --config %s --force
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, binPath, caddyFilePath, binPath, caddyFilePath)
		if err := writeFileAtomic(caddyUnitPath, []byte(unit), 0o644); err != nil {
			return err
		}
	}
	return runCmd("systemctl", "daemon-reload")
}

func reloadOrRestart(unit string) error {
	if unit == "caddy" {
		_ = ensureCaddyUnit(resolveCaddyBin())
	}
	if err := runCmd("systemctl", "reload", unit); err == nil {
		return nil
	}
	return runCmd("systemctl", "restart", unit)
}

func resolveCaddyBin() string {
	for _, p := range []string{caddyBinPath, "/usr/bin/caddy"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("caddy"); err == nil {
		return p
	}
	return caddyBinPath
}

func UnitStatus(target string) string {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "caddy" {
		if _, err := os.Stat(caddyBinPath); err != nil {
			if _, err2 := exec.LookPath("caddy"); err2 != nil {
				return "未安装"
			}
		}
	} else if _, err := exec.LookPath(target); err != nil {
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

// detectLegacyProxy 仅检测真正会造成冲突的残留（masked unit、多份二进制并存等），
// 正常的同径已装版本视为可升级目标，不误报为历史残留。
func detectLegacyProxy(target string) []LegacyFinding {
	var found []LegacyFinding
	switch target {
	case "caddy":
		if isSymlinkToDevNull(caddyUnitPath) || isUnitMasked("caddy.service") {
			found = append(found, LegacyFinding{
				Kind: "masked",
				Path: caddyUnitPath,
				Note: "masked -> /dev/null",
			})
		}
		_, hasAptBin := os.Stat("/usr/bin/caddy")
		_, hasLocalBin := os.Stat(caddyBinPath)
		if hasAptBin == nil && hasLocalBin == nil {
			found = append(found, LegacyFinding{
				Kind: "binary",
				Path: "/usr/bin/caddy",
				Note: "duplicate APT binary alongside " + caddyBinPath,
			})
		}
	case "nginx":
		if isSymlinkToDevNull("/etc/systemd/system/nginx.service") || isUnitMasked("nginx.service") {
			found = append(found, LegacyFinding{
				Kind: "masked",
				Path: "/etc/systemd/system/nginx.service",
				Note: "masked -> /dev/null",
			})
		}
	}
	return found
}

func backupLegacyProxy(target string, findings []LegacyFinding) (string, error) {
	ts := time.Now().Format("20060102-150405")
	backupDir := filepath.Join(config.BackupDir, fmt.Sprintf("legacy-%s-%s", target, ts))
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return "", err
	}
	for _, f := range findings {
		info, err := os.Lstat(f.Path)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		data, err := os.ReadFile(f.Path)
		if err != nil {
			continue
		}
		dst := filepath.Join(backupDir, strings.TrimPrefix(filepath.Clean(f.Path), "/"))
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		_ = writeFileAtomic(dst, data, 0o600)
	}
	return backupDir, nil
}

func promptLegacyProxyAction(target string, findings []LegacyFinding) LegacyAction {
	if len(findings) == 0 {
		return LegacyKeep
	}
	if envPolicy := strings.ToLower(strings.TrimSpace(os.Getenv("PMGR_LEGACY_POLICY"))); envPolicy != "" {
		switch envPolicy {
		case "clean":
			return LegacyClean
		case "abort":
			return LegacyAbort
		default:
			return LegacyKeep
		}
	}

	fmt.Printf("\n[检测] 发现 %s 冲突残留（%d 项）：\n", target, len(findings))
	for _, f := range findings {
		fmt.Printf("  - [%s] %s (%s)\n", f.Kind, f.Path, f.Note)
	}
	fmt.Print("处理方式: [k] 保留并继续  [c] 备份后清理冲突项  [q] 取消 (默认 k): ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "c", "clean":
		return LegacyClean
	case "q", "abort":
		return LegacyAbort
	default:
		return LegacyKeep
	}
}

func handleLegacyProxy(target string) error {
	findings := detectLegacyProxy(target)
	if len(findings) == 0 {
		return nil
	}
	action := promptLegacyProxyAction(target, findings)
	if action == LegacyAbort {
		return fmt.Errorf("已取消安装 %s", target)
	}
	if backupDir, err := backupLegacyProxy(target, findings); err == nil && len(findings) > 0 {
		fmt.Printf("[备份] 已备份至 %s\n", backupDir)
	}
	if action == LegacyKeep {
		if target == "caddy" && (isUnitMasked("caddy.service") || isSymlinkToDevNull(caddyUnitPath)) {
			_ = exec.Command("systemctl", "unmask", "caddy.service").Run()
			if isSymlinkToDevNull(caddyUnitPath) {
				_ = os.Remove(caddyUnitPath)
			}
			_ = exec.Command("systemctl", "daemon-reload").Run()
		}
		return nil
	}

	svc := target + ".service"
	_ = exec.Command("systemctl", "stop", svc).Run()
	if target == "caddy" {
		_ = exec.Command("systemctl", "unmask", svc).Run()
	}
	for _, f := range findings {
		if f.Kind == "binary" || f.Kind == "masked" || f.Kind == "unit" {
			_ = os.Remove(f.Path)
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

func caddyArch() string {
	switch runtime.GOARCH {
	case "arm64":
		return "arm64"
	case "386":
		return "386"
	default:
		return "amd64"
	}
}

func downloadWithProxyFallback(directURL, tmpFile string) error {
	if proxyPrefix := strings.TrimSpace(os.Getenv("GH_PROXY")); proxyPrefix != "" {
		if !strings.HasSuffix(proxyPrefix, "/") {
			proxyPrefix += "/"
		}
		proxiedURL := proxyPrefix + directURL
		fmt.Printf("[下载] 尝试代理: %s\n", proxiedURL)
		err := runCmdStream("curl", "-fsSL", "--connect-timeout", "8", "--max-time", "45", "--retry", "1", "--retry-delay", "1", proxiedURL, "-o", tmpFile)
		if err == nil {
			return nil
		}
		_ = os.Remove(tmpFile)
		fmt.Printf("[回落] 代理下载失败或超时，改用直连: %v\n", err)
	}

	fmt.Printf("[下载] 直连: %s\n", directURL)
	err := runCmdStream("curl", "-fsSL", "--connect-timeout", "10", "--max-time", "90", "--retry", "1", "--retry-delay", "2", directURL, "-o", tmpFile)
	if err != nil {
		_ = os.Remove(tmpFile)
		return err
	}
	return nil
}

func installCaddyBinaryFallback() error {
	arch := caddyArch()
	tmpFile := fmt.Sprintf("/tmp/caddy.%d", time.Now().UnixNano())
	defer func() { _ = os.Remove(tmpFile) }()

	directURL := fmt.Sprintf("https://caddyserver.com/api/download?os=linux&arch=%s", arch)
	fmt.Printf("[安装/升级] 下载 Caddy 静态二进制 (%s)...\n", arch)
	if err := downloadWithProxyFallback(directURL, tmpFile); err != nil {
		return fmt.Errorf("静态二进制下载失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(caddyBinPath), 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpFile, caddyBinPath); err != nil {
		data, rErr := os.ReadFile(tmpFile)
		if rErr != nil {
			return err
		}
		if wErr := writeFileAtomic(caddyBinPath, data, 0o755); wErr != nil {
			return wErr
		}
	}
	_ = os.Chmod(caddyBinPath, 0o755)
	return ensureCaddyUnit(caddyBinPath)
}

func installCaddyViaApt() error {
	script := `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -o Acquire::Retries=1 -o Acquire::http::Timeout=15
apt-get install -y --no-install-recommends debian-keyring debian-archive-keyring apt-transport-https curl ca-certificates
curl -1sLf --connect-timeout 10 --max-time 30 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf --connect-timeout 10 --max-time 30 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
apt-get update -o Acquire::Retries=1 -o Acquire::http::Timeout=15
apt-get install -y --no-install-recommends caddy`
	if err := runCmdStream("bash", "-c", script); err != nil {
		return err
	}
	return ensureCaddyUnit(resolveCaddyBin())
}

func InstallOrUpdate(target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if err := handleLegacyProxy(target); err != nil {
		return err
	}

	switch target {
	case "nginx":
		if !hasApt() {
			return fmt.Errorf("当前系统不支持自动安装 nginx（仅实现 apt-get）")
		}
		if err := runCmdStream("apt-get", "update"); err != nil {
			return err
		}
		return runCmdStream("env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "nginx")
	case "caddy":
		if os.Getenv("PMGR_CADDY_USE_APT") == "1" && hasApt() {
			if err := installCaddyViaApt(); err == nil {
				return nil
			}
			fmt.Printf("[提示] APT 源安装失败，改用静态二进制回退\n")
		}
		if err := installCaddyBinaryFallback(); err == nil {
			return nil
		}
		if hasApt() {
			fmt.Printf("[提示] 静态二进制下载失败，尝试 APT 源回退\n")
			return installCaddyViaApt()
		}
		return fmt.Errorf("安装/升级 caddy 失败")
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
}

func restartCaddyAfterUpgrade() error {
	bin := resolveCaddyBin()
	if err := ensureCaddyUnit(bin); err != nil {
		return err
	}
	if _, err := os.Stat(caddyFilePath); err != nil {
		fmt.Printf("[提示] 未找到 %s，跳过自动重启（首次切换反代时会生成）\n", caddyFilePath)
		return nil
	}
	if err := runCmd(bin, "validate", "--config", caddyFilePath, "--adapter", "caddyfile"); err != nil {
		return fmt.Errorf("Caddyfile 校验未通过，跳过自动重启: %w", err)
	}
	// 二进制替换后必须 restart 才能加载新版本；若未启用则先 enable --now
	if exec.Command("systemctl", "is-active", "--quiet", "caddy").Run() == nil {
		return runCmd("systemctl", "restart", "caddy")
	}
	if exec.Command("systemctl", "is-enabled", "--quiet", "caddy").Run() == nil {
		return runCmd("systemctl", "start", "caddy")
	}
	return nil
}

func Uninstall(target string, s *config.State) error {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "caddy", "nginx":
		_ = exec.Command("systemctl", "disable", "--now", target).Run()
		if hasApt() {
			_ = runCmdStream("bash", "-c", fmt.Sprintf("DEBIAN_FRONTEND=noninteractive apt-get remove -y %s", target))
		}
		if target == "caddy" {
			_ = os.Remove(caddyBinPath)
			_ = os.Remove(caddyUnitPath)
			_ = exec.Command("systemctl", "daemon-reload").Run()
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
			if err := ensureCaddyUnit(resolveCaddyBin()); err != nil {
				return err
			}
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
