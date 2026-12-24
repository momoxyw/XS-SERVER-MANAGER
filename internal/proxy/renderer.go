package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

func RenderCaddy(s *config.State) string {
	var b strings.Builder
	domain := s.Settings.Domain
	if domain == "" {
		domain = ":443"
	}
	fmt.Fprintf(&b, "%s {\n", domain)
	for _, n := range s.Nodes {
		if !n.Enabled || n.Mode != "cdn" || n.Path == "" {
			continue
		}
		switch n.Transport {
		case "grpc":
			fmt.Fprintf(&b, "\thandle /%s/* {\n\t\treverse_proxy h2c://127.0.0.1:%d\n\t}\n",
				strings.Trim(n.Path, "/"), n.Port)
		case "xhttp", "ws":
			fmt.Fprintf(&b, "\thandle %s* {\n\t\treverse_proxy 127.0.0.1:%d\n\t}\n",
				n.Path, n.Port)
		}
	}
	fmt.Fprintf(&b, "\thandle {\n\t\trespond \"OK\" 200\n\t}\n}\n")
	return b.String()
}

func RenderNginx(s *config.State) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server {\n\tlisten 443 ssl http2;\n\tlisten [::]:443 ssl http2;\n\tserver_name %s;\n\n", s.Settings.Domain)
	fmt.Fprintf(&b, "\tssl_certificate %s/fullchain.pem;\n\tssl_certificate_key %s/privkey.pem;\n\n", config.CertDir, config.CertDir)
	for _, n := range s.Nodes {
		if !n.Enabled || n.Mode != "cdn" || n.Path == "" {
			continue
		}
		switch n.Transport {
		case "grpc":
			fmt.Fprintf(&b, "\tlocation /%s {\n\t\tgrpc_pass grpc://127.0.0.1:%d;\n\t}\n\n",
				strings.Trim(n.Path, "/"), n.Port)
		case "xhttp":
			fmt.Fprintf(&b, "\tlocation %s {\n\t\tproxy_pass http://127.0.0.1:%d;\n\t\tproxy_http_version 1.1;\n\t\tproxy_buffering off;\n\t\tproxy_request_buffering off;\n\t\tproxy_set_header Host $host;\n\t}\n\n",
				n.Path, n.Port)
		case "ws":
			fmt.Fprintf(&b, "\tlocation %s {\n\t\tproxy_pass http://127.0.0.1:%d;\n\t\tproxy_http_version 1.1;\n\t\tproxy_set_header Upgrade $http_upgrade;\n\t\tproxy_set_header Connection \"upgrade\";\n\t\tproxy_set_header Host $host;\n\t}\n\n",
				n.Path, n.Port)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// Switch 一键切换反代 (caddy | nginx)
func Switch(s *config.State, target string) error {
	switch target {
	case "caddy":
		_ = os.WriteFile("/etc/caddy/Caddyfile", []byte(RenderCaddy(s)), 0o644)
		_ = exec.Command("systemctl", "disable", "--now", "nginx").Run()
		if err := exec.Command("caddy", "validate", "--config", "/etc/caddy/Caddyfile").Run(); err != nil {
			return fmt.Errorf("Caddyfile 校验失败: %w", err)
		}
		if err := exec.Command("systemctl", "enable", "--now", "caddy").Run(); err != nil {
			return err
		}
	case "nginx":
		_ = os.WriteFile("/etc/nginx/conf.d/proxy-mgr.conf", []byte(RenderNginx(s)), 0o644)
		_ = exec.Command("systemctl", "disable", "--now", "caddy").Run()
		if err := exec.Command("nginx", "-t").Run(); err != nil {
			return fmt.Errorf("Nginx 配置校验失败: %w", err)
		}
		if err := exec.Command("systemctl", "enable", "--now", "nginx").Run(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
	s.Settings.ReverseProxy = target
	return s.Save()
}
