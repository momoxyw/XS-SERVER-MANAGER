package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

const (
	legacyXrayConfigPath = "/usr/local/etc/xray/config.json"
	legacyXrayUnitName   = "xray.service"
)

type CoreSpec struct {
	Name       string
	Repo       string
	BinaryName string
	UnitName   string
}

var Specs = map[string]CoreSpec{
	"xray": {
		Name:       "xray",
		Repo:       "XTLS/Xray-core",
		BinaryName: "xray",
		UnitName:   "proxy-mgr-xray.service",
	},
	"sing-box": {
		Name:       "sing-box",
		Repo:       "SagerNet/sing-box",
		BinaryName: "sing-box",
		UnitName:   "proxy-mgr-singbox.service",
	},
}

var httpClient = &http.Client{
	Timeout: 60 * time.Second,
}

var proxyClient = &http.Client{
	Timeout: 25 * time.Second,
}

type ghRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func buildProxyURL(proxyPrefix, rawURL string) string {
	p := strings.TrimSpace(proxyPrefix)
	if p == "" {
		return ""
	}
	return strings.TrimRight(p, "/") + "/" + rawURL
}

func fetchRelease(client *http.Client, url string) (ghRelease, error) {
	var rel ghRelease
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return rel, err
	}
	req.Header.Set("User-Agent", "proxy-mgr")
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		return rel, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return rel, fmt.Errorf("查询 Release 失败 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return rel, err
	}
	return rel, nil
}

func fetchReleaseWithFallback(directAPIURL, ghProxy string) (ghRelease, error) {
	if proxiedURL := buildProxyURL(ghProxy, directAPIURL); proxiedURL != "" {
		fmt.Printf("[%s] 尝试通过代理查询 Release: %s\n", directAPIURL, proxiedURL)
		if rel, err := fetchRelease(proxyClient, proxiedURL); err == nil {
			return rel, nil
		} else {
			fmt.Printf("[%s] 代理查询失败或超时，回落直连: %v\n", directAPIURL, err)
		}
	}
	return fetchRelease(httpClient, directAPIURL)
}

func InstallOrUpdate(coreName, ghProxy string) error {
	key := strings.ToLower(strings.TrimSpace(coreName))
	spec, ok := Specs[key]
	if !ok {
		return fmt.Errorf("未知核心: %s", coreName)
	}

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", spec.Repo)
	rel, err := fetchReleaseWithFallback(apiURL, ghProxy)
	if err != nil {
		return err
	}

	assetURL, err := matchAsset(spec.Name, rel)
	if err != nil {
		return err
	}

	tmpDir, err := os.MkdirTemp("", "pmgr-"+spec.Name+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	archive := filepath.Join(tmpDir, filepath.Base(assetURL))
	if err := downloadWithProxyFallback(assetURL, ghProxy, archive); err != nil {
		return err
	}

	dstBin := filepath.Join(config.BinDir, spec.BinaryName)
	if err := extractBinary(spec.BinaryName, archive, dstBin); err != nil {
		return err
	}

	if err := writeSystemdUnit(spec); err != nil {
		return err
	}

	fmt.Printf("[%s] 已安装/更新至 %s\n", spec.Name, rel.TagName)
	if key == "xray" {
		runtimeCfg := filepath.Join(config.RuntimeDir, "xray.json")
		if _, err := os.Stat(runtimeCfg); err == nil {
			if err := SyncAndRestartXray(runtimeCfg); err != nil {
				fmt.Printf("[警告] 同步/重启 xray 失败: %v\n", err)
			}
		}
	} else if key == "sing-box" {
		runtimeCfg := filepath.Join(config.RuntimeDir, "singbox.json")
		if _, err := os.Stat(runtimeCfg); err == nil {
			if err := SyncAndRestartSingBox(runtimeCfg); err != nil {
				fmt.Printf("[警告] 同步/重启 sing-box 失败: %v\n", err)
			}
		}
	}
	return nil
}

func matchAsset(name string, rel ghRelease) (string, error) {
	arch := runtime.GOARCH // amd64 | arm64
	var want string
	switch name {
	case "xray":
		if arch == "amd64" {
			want = "Xray-linux-64.zip"
		} else {
			want = "Xray-linux-arm64-v8a.zip"
		}
	case "sing-box":
		want = fmt.Sprintf("linux-%s.tar.gz", arch)
	}

	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.HasSuffix(lower, ".dgst") || strings.HasSuffix(lower, ".sha256") || strings.HasSuffix(lower, ".sha512") {
			continue
		}
		if name == "sing-box" && (strings.Contains(lower, "android") || strings.Contains(lower, "darwin") || strings.Contains(lower, "windows")) {
			continue
		}
		if strings.Contains(a.Name, want) {
			return a.BrowserDownloadURL, nil
		}
	}
	return "", fmt.Errorf("未找到匹配 %s (%s) 的发布包", name, arch)
}

func downloadWithProxyFallback(directURL, ghProxy, dst string) error {
	if proxiedURL := buildProxyURL(ghProxy, directURL); proxiedURL != "" {
		fmt.Printf("[下载] 尝试代理: %s\n", proxiedURL)
		if err := downloadFileWithClient(proxyClient, proxiedURL, dst); err == nil {
			return nil
		} else {
			_ = os.Remove(dst + ".part")
			_ = os.Remove(dst)
			fmt.Printf("[回落] 代理下载失败或超时，改用直连: %v\n", err)
		}
	}

	fmt.Printf("[下载] 直连: %s\n", directURL)
	if err := downloadFileWithClient(httpClient, directURL, dst); err != nil {
		_ = os.Remove(dst + ".part")
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func downloadFileWithClient(client *http.Client, rawURL, dst string) error {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "proxy-mgr")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败 HTTP %d: %s", resp.StatusCode, rawURL)
	}
	tmp := dst + ".part"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func extractBinary(binName, archive, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmpExtract := filepath.Dir(archive)
	var cmd *exec.Cmd
	if strings.HasSuffix(archive, ".zip") {
		cmd = exec.Command("unzip", "-o", archive, binName, "-d", tmpExtract)
	} else {
		cmd = exec.Command("tar", "-xzf", archive, "-C", tmpExtract)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("解压失败: %v (%s)", err, string(out))
	}

	var found string
	_ = filepath.WalkDir(tmpExtract, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == binName {
			found = p
		}
		return nil
	})
	if found == "" {
		return fmt.Errorf("压缩包中未找到 %s", binName)
	}

	// 备份旧二进制，方便回滚
	if _, err := os.Stat(dst); err == nil {
		_ = os.MkdirAll(config.BackupDir, 0o755)
		bakPath := filepath.Join(config.BackupDir, fmt.Sprintf("%s-%d.bak", binName, time.Now().Unix()))
		_ = copyFile(dst, bakPath, 0o755)
	}

	tmpDst := dst + ".new"
	if err := copyFile(found, tmpDst, 0o755); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return os.Rename(tmpDst, dst)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func copyAtomicWithMode(src, dst string, mode os.FileMode, gid int) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", dst, time.Now().UnixNano())
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if gid >= 0 {
		_ = os.Chown(tmp, 0, gid)
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func resolveXrayBinary() string {
	candidates := []string{
		filepath.Join(config.BinDir, "xray"),
		"/usr/local/bin/xray",
		"/usr/bin/xray",
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	return "/usr/local/bin/xray"
}

func resolveSingBoxBinary() string {
	candidates := []string{
		filepath.Join(config.BinDir, "sing-box"),
		"/usr/local/bin/sing-box",
		"/usr/bin/sing-box",
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return filepath.Join(config.BinDir, "sing-box")
}

func lookupXrayGID() int {
	if g, err := user.LookupGroup("xray"); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			return gid
		}
	}
	return -1
}

func unitUsesLegacyXrayConfig() bool {
	out, err := exec.Command("systemctl", "cat", legacyXrayUnitName).Output()
	if err != nil {
		return false
	}
	text := string(out)
	return strings.Contains(text, legacyXrayConfigPath) && strings.Contains(text, "ExecStart=")
}

func validateXrayConfig(binPath, cfgPath string) error {
	out, err := exec.Command(binPath, "run", "-test", "-c", cfgPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("xray 配置校验失败 (%s): %w (%s)", cfgPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func coreHasInbounds(cfgPath string) bool {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return false
	}
	var parsed struct {
		Inbounds []any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return false
	}
	return len(parsed.Inbounds) > 0
}

// SyncAndRestartXray 在面板渲染完 runtime/xray.json 后调用，统一校验、同步生产路径并重启服务。
func SyncAndRestartXray(runtimeCfgPath string) error {
	if runtimeCfgPath == "" {
		runtimeCfgPath = filepath.Join(config.RuntimeDir, "xray.json")
	}
	bin := resolveXrayBinary()
	if err := validateXrayConfig(bin, runtimeCfgPath); err != nil {
		return err
	}

	if _, err := os.Stat(legacyXrayConfigPath); err == nil && unitUsesLegacyXrayConfig() {
		_ = os.MkdirAll(config.BackupDir, 0o755)
		bak := filepath.Join(config.BackupDir, fmt.Sprintf("legacy-xray-config-%d.json.bak", time.Now().Unix()))
		_ = copyAtomicWithMode(legacyXrayConfigPath, bak, 0o600, -1)

		gid := lookupXrayGID()
		if err := copyAtomicWithMode(runtimeCfgPath, legacyXrayConfigPath, 0o640, gid); err != nil {
			return fmt.Errorf("同步 %s 失败: %w", legacyXrayConfigPath, err)
		}
		if out, err := exec.Command("systemctl", "restart", legacyXrayUnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("重启 %s 失败: %w (%s)", legacyXrayUnitName, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	spec := Specs["xray"]
	if !coreHasInbounds(runtimeCfgPath) {
		if exec.Command("systemctl", "is-active", "--quiet", spec.UnitName).Run() == nil {
			_ = exec.Command("systemctl", "stop", spec.UnitName).Run()
		}
		return nil
	}

	if _, err := os.Stat("/etc/systemd/system/" + spec.UnitName); err != nil {
		if err := writeSystemdUnit(spec); err != nil {
			return err
		}
	}

	if exec.Command("systemctl", "is-active", "--quiet", spec.UnitName).Run() == nil {
		if out, err := exec.Command("systemctl", "restart", spec.UnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("重启 %s 失败: %w (%s)", spec.UnitName, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if out, err := exec.Command("systemctl", "enable", "--now", spec.UnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("启用并启动 %s 失败: %w (%s)", spec.UnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// SyncAndRestartSingBox 在面板渲染完 runtime/singbox.json 后调用：
// 有启用入站时校验并 enable --now / restart；无入站时若在跑则停止，避免空载常驻。
func SyncAndRestartSingBox(runtimeCfgPath string) error {
	if runtimeCfgPath == "" {
		runtimeCfgPath = filepath.Join(config.RuntimeDir, "singbox.json")
	}
	spec := Specs["sing-box"]
	if !coreHasInbounds(runtimeCfgPath) {
		if exec.Command("systemctl", "is-active", "--quiet", spec.UnitName).Run() == nil {
			_ = exec.Command("systemctl", "stop", spec.UnitName).Run()
		}
		return nil
	}

	bin := resolveSingBoxBinary()
	if out, err := exec.Command(bin, "check", "-c", runtimeCfgPath).CombinedOutput(); err != nil {
		return fmt.Errorf("sing-box 配置校验失败 (%s): %w (%s)", runtimeCfgPath, err, strings.TrimSpace(string(out)))
	}

	if _, err := os.Stat("/etc/systemd/system/" + spec.UnitName); err != nil {
		if err := writeSystemdUnit(spec); err != nil {
			return err
		}
	}

	if exec.Command("systemctl", "is-active", "--quiet", spec.UnitName).Run() == nil {
		if out, err := exec.Command("systemctl", "restart", spec.UnitName).CombinedOutput(); err != nil {
			return fmt.Errorf("重启 %s 失败: %w (%s)", spec.UnitName, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if out, err := exec.Command("systemctl", "enable", "--now", spec.UnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("启用并启动 %s 失败: %w (%s)", spec.UnitName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeSystemdUnit(spec CoreSpec) error {
	bin := filepath.Join(config.BinDir, spec.BinaryName)
	var execStart string
	if spec.Name == "xray" {
		execStart = fmt.Sprintf("%s run -c %s/xray.json", bin, config.RuntimeDir)
	} else {
		execStart = fmt.Sprintf("%s run -c %s/singbox.json", bin, config.RuntimeDir)
	}
	unit := fmt.Sprintf(`[Unit]
Description=Proxy Manager - %s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, spec.Name, execStart)

	path := "/etc/systemd/system/" + spec.UnitName
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

func candidateUnits(spec CoreSpec) []string {
	units := []string{spec.UnitName}
	switch spec.Name {
	case "xray":
		units = append(units, "xray.service", "xray")
	case "sing-box":
		units = append(units, "sing-box.service", "sing-box", "singbox.service", "singbox")
	}
	seen := make(map[string]struct{}, len(units))
	var out []string
	for _, u := range units {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func isAnyUnitActive(units []string) bool {
	for _, u := range units {
		out, err := exec.Command("systemctl", "is-active", u).Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			return true
		}
	}
	return false
}

func isCoreProcessRunning(spec CoreSpec) bool {
	selfPID := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}

	targets := []string{
		filepath.Join(config.BinDir, spec.BinaryName),
		"/usr/local/bin/" + spec.BinaryName,
		"/usr/bin/" + spec.BinaryName,
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		var pid int
		if _, err := fmt.Sscanf(name, "%d", &pid); err != nil || pid == selfPID {
			continue
		}

		if exeLink, err := os.Readlink(filepath.Join("/proc", name, "exe")); err == nil {
			base := filepath.Base(exeLink)
			if base == spec.BinaryName {
				return true
			}
			for _, t := range targets {
				if exeLink == t {
					return true
				}
			}
		}

		cmdBytes, err := os.ReadFile(filepath.Join("/proc", name, "cmdline"))
		if err != nil || len(cmdBytes) == 0 {
			continue
		}
		parts := strings.Split(string(cmdBytes), "\x00")
		if len(parts) == 0 || parts[0] == "" {
			continue
		}
		argv0 := parts[0]
		if filepath.Base(argv0) == spec.BinaryName {
			return true
		}
		for _, t := range targets {
			if argv0 == t {
				return true
			}
		}
	}
	return false
}

func Status(coreName string) string {
	key := strings.ToLower(strings.TrimSpace(coreName))
	spec, ok := Specs[key]
	if !ok {
		return "unknown"
	}
	if isAnyUnitActive(candidateUnits(spec)) {
		return "active"
	}
	if isCoreProcessRunning(spec) {
		return "active"
	}
	return "inactive"
}

func Uninstall(coreName string) error {
	key := strings.ToLower(strings.TrimSpace(coreName))
	spec, ok := Specs[key]
	if !ok {
		return fmt.Errorf("未知核心: %s", coreName)
	}
	_ = exec.Command("systemctl", "disable", "--now", spec.UnitName).Run()
	_ = os.Remove("/etc/systemd/system/" + spec.UnitName)
	_ = os.Remove(filepath.Join(config.BinDir, spec.BinaryName))
	return exec.Command("systemctl", "daemon-reload").Run()
}

// PurgeAll 彻底卸载 xray、sing-box、caddy、nginx 及遗留服务，并清空数据与入口。
func PurgeAll(extraBinPaths ...string) error {
	var errs []string

	for _, name := range []string{"xray", "sing-box"} {
		if err := Uninstall(name); err != nil {
			errs = append(errs, fmt.Sprintf("卸载 %s 失败: %v", name, err))
		}
	}

	extraUnits := []string{
		legacyXrayUnitName,
		"caddy.service",
		"caddy",
		"nginx.service",
		"nginx",
		"sing-box.service",
		"sing-box",
		"singbox.service",
		"singbox",
	}
	for _, u := range extraUnits {
		_ = exec.Command("systemctl", "stop", u).Run()
		_ = exec.Command("systemctl", "disable", u).Run()
	}

	unitGlobs := []string{
		"/etc/systemd/system/proxy-mgr-*.service",
		"/etc/systemd/system/xray*.service",
		"/etc/systemd/system/sing-box*.service",
		"/etc/systemd/system/singbox*.service",
		"/etc/systemd/system/caddy*.service",
	}
	for _, pattern := range unitGlobs {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, unitPath := range matches {
			unitName := filepath.Base(unitPath)
			_ = exec.Command("systemctl", "disable", "--now", unitName).Run()
			if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("删除 %s 失败: %v", unitPath, err))
			}
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = exec.Command("systemctl", "reset-failed").Run()

	// 清理残留核心与反代进程（排除当前面板进程）
	selfPID := os.Getpid()
	for _, procName := range []string{"xray", "sing-box", "singbox", "caddy", "nginx"} {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			break
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			name := entry.Name()
			if name == "" || name[0] < '0' || name[0] > '9' {
				continue
			}
			var pid int
			if _, err := fmt.Sscanf(name, "%d", &pid); err != nil || pid == selfPID {
				continue
			}
			cmdBytes, err := os.ReadFile(filepath.Join("/proc", name, "cmdline"))
			if err != nil || len(cmdBytes) == 0 {
				continue
			}
			argv0 := strings.Split(string(cmdBytes), "\x00")[0]
			if filepath.Base(argv0) == procName {
				_ = exec.Command("kill", "-TERM", strconv.Itoa(pid)).Run()
			}
		}
	}

	dirsToRemove := []string{
		config.BaseDir,
		"/usr/local/etc/xray",
		"/etc/xray",
		"/etc/sing-box",
		"/etc/caddy",
		"/etc/nginx",
	}
	for _, dir := range dirsToRemove {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Sprintf("删除目录 %s 失败: %v", dir, err))
		}
	}

	filesToRemove := []string{
		"/usr/local/bin/xray",
		"/usr/bin/xray",
		"/usr/local/bin/sing-box",
		"/usr/local/bin/singbox",
		"/usr/bin/sing-box",
		"/usr/local/bin/caddy",
		"/usr/bin/caddy",
		"/usr/sbin/nginx",
		"/usr/local/bin/proxy-mgr",
		"/usr/local/bin/xs-manager",
	}
	filesToRemove = append(filesToRemove, extraBinPaths...)
	if exe, err := os.Executable(); err == nil {
		filesToRemove = append(filesToRemove, exe)
	}

	seen := make(map[string]struct{}, len(filesToRemove))
	for _, p := range filesToRemove {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}

		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Sprintf("删除文件 %s 失败: %v", p, err))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}
