package proxy

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type LegacyFinding struct {
	Kind string // binary | unit | dropin | config | masked
	Path string
	Note string
}

type LegacyAction string

const (
	LegacyKeep    LegacyAction = "keep"
	LegacyClean   LegacyAction = "clean"
	LegacyAbort   LegacyAction = "abort"
)

func DetectLegacyCore(core string) []LegacyFinding {
	var candidates []LegacyFinding

	switch core {
	case "xray":
		candidates = []LegacyFinding{
			{Kind: "binary", Path: "/usr/local/bin/xray", Note: "legacy xray binary"},
			{Kind: "unit", Path: "/etc/systemd/system/xray.service", Note: "existing xray unit"},
			{Kind: "dropin", Path: "/etc/systemd/system/xray.service.d/10-donot_touch_single_conf.conf", Note: "may override ExecStart config path"},
			{Kind: "config", Path: "/usr/local/etc/xray/config.json", Note: "legacy xray config (check REALITY/inbounds)"},
		}
	case "caddy":
		candidates = []LegacyFinding{
			{Kind: "binary", Path: "/usr/bin/caddy", Note: "APT caddy binary"},
			{Kind: "binary", Path: "/usr/local/bin/caddy", Note: "manual caddy binary"},
			{Kind: "unit", Path: "/etc/systemd/system/caddy.service", Note: "existing caddy unit"},
			{Kind: "unit", Path: "/lib/systemd/system/caddy.service", Note: "package caddy unit"},
		}
	}

	var found []LegacyFinding
	for _, item := range candidates {
		info, err := os.Lstat(item.Path)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(item.Path)
			if target == "/dev/null" {
				item.Kind = "masked"
				item.Note = "masked -> /dev/null"
			}
		}
		found = append(found, item)
	}
	return found
}

func BackupLegacy(core string, findings []LegacyFinding) (string, error) {
	ts := time.Now().Format("20060102-150405")
	backupDir := filepath.Join("/opt/proxy-mgr/data/backups", fmt.Sprintf("legacy-%s-%s", core, ts))
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return "", err
	}
	for _, f := range findings {
		dst := filepath.Join(backupDir, strings.TrimPrefix(filepath.Clean(f.Path), "/"))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return backupDir, err
		}
		data, err := os.ReadFile(f.Path)
		if err == nil {
			_ = os.WriteFile(dst, data, 0o600)
		}
	}
	return backupDir, nil
}

func PromptLegacyAction(core string, findings []LegacyFinding) LegacyAction {
	if len(findings) == 0 {
		return LegacyKeep
	}
	fmt.Printf("\n[检测] 发现 %s 历史残留（共 %d 项）：\n", core, len(findings))
	for _, f := range findings {
		fmt.Printf("  - [%s] %s (%s)\n", f.Kind, f.Path, f.Note)
	}
	fmt.Print("请选择处理方式: [k] 保留并继续  [c] 备份后清理冲突项  [q] 取消安装 (默认 k): ")

	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "c", "clean":
		return LegacyClean
	case "q", "abort":
		return LegacyAbort
	default:
		return LegacyKeep
	}
}

func ApplyLegacyPolicy(core string, findings []LegacyFinding, action LegacyAction) error {
	if len(findings) == 0 || action == LegacyAbort {
		return nil
	}
	backupDir, err := BackupLegacy(core, findings)
	if err != nil {
		return fmt.Errorf("备份旧核心失败: %w", err)
	}
	fmt.Printf("[备份] 已备份至 %s\n", backupDir)

	if action == LegacyKeep {
		return nil
	}

	svc := core + ".service"
	_ = exec.Command("systemctl", "stop", svc).Run()
	if core == "caddy" {
		_ = exec.Command("systemctl", "unmask", svc).Run()
	}

	for _, f := range findings {
		// 默认清理二进制、masked 链接和 drop-in；配置文件更稳妥的做法是保留在备份目录或按需再删
		if f.Kind == "binary" || f.Kind == "masked" || f.Kind == "dropin" || f.Kind == "unit" {
			_ = os.RemoveAll(f.Path)
		}
	}
	if core == "xray" {
		_ = os.RemoveAll("/etc/systemd/system/xray.service.d")
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}
