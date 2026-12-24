package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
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

type ghRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func InstallOrUpdate(coreName, ghProxy string) error {
	spec, ok := Specs[coreName]
	if !ok {
		return fmt.Errorf("未知核心: %s", coreName)
	}

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", spec.Repo)
	resp, err := http.Get(apiURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return err
	}

	assetURL, err := matchAsset(spec.Name, rel)
	if err != nil {
		return err
	}
	if ghProxy != "" {
		assetURL = strings.TrimRight(ghProxy, "/") + "/" + assetURL
	}

	tmpDir, err := os.MkdirTemp("", "pmgr-"+spec.Name+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	archive := filepath.Join(tmpDir, filepath.Base(assetURL))
	if err := downloadFile(assetURL, archive); err != nil {
		return err
	}

	if err := extractBinary(spec.BinaryName, archive, filepath.Join(config.BinDir, spec.BinaryName)); err != nil {
		return err
	}

	if err := writeSystemdUnit(spec); err != nil {
		return err
	}

	fmt.Printf("[%s] 已安装/更新至 %s\n", spec.Name, rel.TagName)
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
		if strings.Contains(a.Name, want) {
			return a.BrowserDownloadURL, nil
		}
	}
	return "", fmt.Errorf("未找到匹配 %s (%s) 的发布包", name, arch)
}

func downloadFile(url, dst string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败 HTTP %d: %s", resp.StatusCode, url)
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, resp.Body)
	return err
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

	// 在解压目录中查找二进制文件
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
	if err := os.Rename(found, dst); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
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

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, spec.Name, execStart)

	path := "/etc/systemd/system/" + spec.UnitName
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		return err
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

func Status(coreName string) string {
	spec, ok := Specs[coreName]
	if !ok {
		return "unknown"
	}
	out, err := exec.Command("systemctl", "is-active", spec.UnitName).Output()
	if err != nil {
		return "inactive"
	}
	return strings.TrimSpace(string(out))
}

func Uninstall(coreName string) error {
	spec, ok := Specs[coreName]
	if !ok {
		return fmt.Errorf("未知核心: %s", coreName)
	}
	_ = exec.Command("systemctl", "disable", "--now", spec.UnitName).Run()
	_ = os.Remove("/etc/systemd/system/" + spec.UnitName)
	_ = os.Remove(filepath.Join(config.BinDir, spec.BinaryName))
	return exec.Command("systemctl", "daemon-reload").Run()
}
