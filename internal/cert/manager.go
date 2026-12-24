package cert

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

type CertInfo struct {
	Domain    string
	CertPath  string
	KeyPath   string
	NotAfter  time.Time
	DaysLeft  int
	Valid     bool
}

// ImportOriginCA 导入 Cloudflare Origin CA 证书与私钥
func ImportOriginCA(domain, certPEM, keyPEM string) (CertInfo, error) {
	dir := filepath.Join(config.CertDir, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return CertInfo{}, err
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	if err := os.WriteFile(certPath, []byte(certPEM), 0o644); err != nil {
		return CertInfo{}, err
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		return CertInfo{}, err
	}
	return Inspect(domain, certPath, keyPath)
}

// IssueACMEStandalone 使用 acme.sh 申请证书（需 80 端口空闲或配合 DNS API）
func IssueACMEStandalone(domain, email string) (CertInfo, error) {
	acmeBin := filepath.Join(os.Getenv("HOME"), ".acme.sh", "acme.sh")
	if _, err := os.Stat(acmeBin); err != nil {
		cmd := exec.Command("bash", "-c", fmt.Sprintf("curl -fsSL https://get.acme.sh | sh -s email=%s", email))
		if out, err := cmd.CombinedOutput(); err != nil {
			return CertInfo{}, fmt.Errorf("安装 acme.sh 失败: %v (%s)", err, string(out))
		}
	}

	issueCmd := exec.Command(acmeBin, "--issue", "-d", domain, "--standalone", "--keylength", "ec-256")
	if out, err := issueCmd.CombinedOutput(); err != nil {
		return CertInfo{}, fmt.Errorf("签发证书失败: %v (%s)", err, string(out))
	}

	dir := filepath.Join(config.CertDir, domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return CertInfo{}, err
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")

	installCmd := exec.Command(acmeBin, "--install-cert", "-d", domain, "--ecc",
		"--fullchain-file", certPath,
		"--key-file", keyPath,
	)
	if out, err := installCmd.CombinedOutput(); err != nil {
		return CertInfo{}, fmt.Errorf("安装证书失败: %v (%s)", err, string(out))
	}
	return Inspect(domain, certPath, keyPath)
}

// RenewAll 触发 acme.sh 续期检查
func RenewAll() error {
	acmeBin := filepath.Join(os.Getenv("HOME"), ".acme.sh", "acme.sh")
	if _, err := os.Stat(acmeBin); err != nil {
		return fmt.Errorf("未检测到 acme.sh")
	}
	out, err := exec.Command(acmeBin, "--cron", "--home", filepath.Dir(acmeBin)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("续期失败: %v (%s)", err, string(out))
	}
	return nil
}

// Inspect 解析 PEM 证书有效期
func Inspect(domain, certPath, keyPath string) (CertInfo, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return CertInfo{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return CertInfo{}, fmt.Errorf("无法解析 PEM: %s", certPath)
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertInfo{}, err
	}
	now := time.Now()
	days := int(time.Until(parsed.NotAfter).Hours() / 24)
	return CertInfo{
		Domain:   domain,
		CertPath: certPath,
		KeyPath:  keyPath,
		NotAfter: parsed.NotAfter,
		DaysLeft: days,
		Valid:    now.Before(parsed.NotAfter) && now.After(parsed.NotBefore),
	}, nil
}
