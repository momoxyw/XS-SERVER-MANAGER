package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/momoxyw/XS-SERVER-MANAGER/internal/config"
)

func normalizeProxyPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func caddyPathMatcher(path string) string {
	if path == "" || path == "/" {
		return "/*"
	}
	return fmt.Sprintf("%s %s/*", path, path)
}

func RenderCaddy(s *config.State) string {
	var b strings.Builder
	domain := strings.TrimSpace(s.Settings.Domain)
	if domain == "" {
		domain = ":443"
	}
	fmt.Fprintf(&b, "%s {\n", domain)
	for _, n := range s.Nodes {
		if !n.Enabled || !strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") || n.Port <= 0 {
			continue
		}
		path := normalizeProxyPath(n.Path)
		if path == "" {
			continue
		}
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		switch transport {
		case "grpc":
			svc := strings.Trim(path, "/")
			fmt.Fprintf(&b, "\thandle /%s /%s/* {\n\t\treverse_proxy h2c://127.0.0.1:%d\n\t}\n",
				svc, svc, n.Port)
		case "xhttp", "ws":
			// 保留完整路径透传给后端（不使用 handle_path 剥离前缀）
			fmt.Fprintf(&b, "\thandle %s {\n\t\treverse_proxy 127.0.0.1:%d\n\t}\n",
				caddyPathMatcher(path), n.Port)
		}
	}
	fmt.Fprintf(&b, "\thandle {\n\t\trespond \"Not Found\" 404\n\t}\n}\n")
	return b.String()
}

func RenderNginx(s *config.State) string {
	var b strings.Builder
	fmt.Fprintf(&b, "server {\n\tlisten 443 ssl http2;\n\tlisten [::]:443 ssl http2;\n\tserver_name %s;\n\n", strings.TrimSpace(s.Settings.Domain))
	fmt.Fprintf(&b, "\tssl_certificate %s/fullchain.pem;\n\tssl_certificate_key %s/privkey.pem;\n\n", config.CertDir, config.CertDir)
	for _, n := range s.Nodes {
		if !n.Enabled || !strings.EqualFold(strings.TrimSpace(n.Mode), "cdn") || n.Port <= 0 {
			continue
		}
		path := normalizeProxyPath(n.Path)
		if path == "" {
			continue
		}
		transport := strings.ToLower(strings.TrimSpace(n.Transport))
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

// Switch 一键切换反代 (caddy | nginx)
func Switch(s *config.State, target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	switch target {
	case "caddy":
		if err := os.WriteFile("/etc/caddy/Caddyfile", []byte(RenderCaddy(s)), 0o644); err != nil {
			return fmt.Errorf("写入 Caddyfile 失败: %w", err)
		}
		_ = exec.Command("systemctl", "disable", "--now", "nginx").Run()
		if err := runCmd("caddy", "validate", "--config", "/etc/caddy/Caddyfile"); err != nil {
			return fmt.Errorf("Caddyfile 校验失败: %w", err)
		}
		if err := runCmd("systemctl", "enable", "--now", "caddy"); err != nil {
			return err
		}
		if err := runCmd("systemctl", "reload", "caddy"); err != nil {
			return err
		}
	case "nginx":
		if err := os.WriteFile("/etc/nginx/conf.d/proxy-mgr.conf", []byte(RenderNginx(s)), 0o644); err != nil {
			return fmt.Errorf("写入 Nginx 配置失败: %w", err)
		}
		_ = exec.Command("systemctl", "disable", "--now", "caddy").Run()
		if err := runCmd("nginx", "-t"); err != nil {
			return fmt.Errorf("Nginx 配置校验失败: %w", err)
		}
		if err := runCmd("systemctl", "enable", "--now", "nginx"); err != nil {
			return err
		}
		if err := runCmd("systemctl", "reload", "nginx"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("不支持的反代类型: %s", target)
	}
	s.Settings.ReverseProxy = target
	return s.Save()
}
