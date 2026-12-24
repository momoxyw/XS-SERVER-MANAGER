package diag

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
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
