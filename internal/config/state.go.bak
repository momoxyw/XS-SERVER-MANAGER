package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	BaseDir    = "/opt/proxy-mgr"
	BinDir     = BaseDir + "/bin"
	DataDir    = BaseDir + "/data"
	CertDir    = DataDir + "/certs"
	BackupDir  = DataDir + "/backups"
	RuntimeDir = BaseDir + "/runtime"
	StatePath  = DataDir + "/state.json"
)

const DefaultSSMethod = "2022-blake3-aes-256-gcm"

type State struct {
	mu       sync.Mutex `json:"-"`
	Settings Settings   `json:"settings"`
	Nodes    []Node     `json:"nodes"`
}

type Settings struct {
	Domain         string            `json:"domain"`
	DefaultCore    string            `json:"default_core"`  // xray | sing-box
	ReverseProxy   string            `json:"reverse_proxy"` // caddy | nginx
	SubToken       string            `json:"sub_token"`
	SubPath        string            `json:"sub_path"`
	GHProxy        string            `json:"gh_proxy"` // 可选 GitHub 加速前缀
	AutoBackup     bool              `json:"auto_backup"`
	ACMEEmail      string            `json:"acme_email,omitempty"`
	CFAPIToken     string            `json:"cf_api_token,omitempty"`
	CFDomainTokens map[string]string `json:"cf_domain_tokens,omitempty"` // 域名 -> Cloudflare API Token
}

type Node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`  // vless, vmess, trojan, shadowsocks, anytls, hysteria2, tuic, shadowtls, naive
	Core      string `json:"core"`      // xray | sing-box
	Transport string `json:"transport"` // xhttp, grpc, ws, tcp, udp
	Mode      string `json:"mode"`      // cdn | direct
	PQEnabled bool   `json:"pq_enabled"`

	Security          string `json:"security"`
	Flow              string `json:"flow"`
	RealityDest       string `json:"reality_dest"`
	RealityServerName string `json:"reality_server_name"`
	RealityPrivateKey string `json:"reality_private_key"`
	RealityPublicKey  string `json:"reality_public_key"`
	RealityShortID    string `json:"reality_short_id"`
	Fingerprint       string `json:"fingerprint"`
	Enabled           bool   `json:"enabled"`

	// 监听与入口
	Listen    string `json:"listen"`     // 127.0.0.1 (CDN) | :: 或 0.0.0.0 (直连)
	Port      int    `json:"port"`       // 内部回源端口或直连公网端口
	Path      string `json:"path"`       // XHTTP/WS 路径或 gRPC serviceName
	XHTTPMode string `json:"xhttp_mode"` // auto | packet-up | stream-one 等
	Domain    string `json:"domain"`     // 节点域名 (直连域名或 CF 域名)
	SNI       string `json:"sni"`        // TLS SNI

	// 认证与 TLS
	UUID           string `json:"uuid"`
	Password       string `json:"password"`
	Method         string `json:"method"`           // SS 加密方式
	TLSType        string `json:"tls_type"`         // none | origin_ca | acme
	SkipCertVerify *bool  `json:"skip_cert_verify"` // nil 时默认不跳过验证 (false)
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`

	// sing-box 内置 ACME DNS-01 (Cloudflare)
	ACMEEnabled bool   `json:"acme_enabled,omitempty"`
	ACMEDomain  string `json:"acme_domain,omitempty"`
	ACMEEmail   string `json:"acme_email,omitempty"`
	CFAPIToken  string `json:"cf_api_token,omitempty"`
}

func genSS2022Key() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func DefaultState() *State {
	return &State{
		Settings: Settings{
			DefaultCore:    "xray",
			ReverseProxy:   "caddy",
			SubPath:        "/sub",
			AutoBackup:     true,
			CFDomainTokens: map[string]string{},
		},
		Nodes: []Node{},
	}
}

// LookupCFToken 按域名查找已记忆的 Cloudflare API Token，找不到则回退全局 CFAPIToken。
func (s *State) LookupCFToken(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d != "" && s.Settings.CFDomainTokens != nil {
		if tok := strings.TrimSpace(s.Settings.CFDomainTokens[d]); tok != "" {
			return tok
		}
	}
	return strings.TrimSpace(s.Settings.CFAPIToken)
}

// RememberCFToken 记录域名对应的 Cloudflare API Token；若全局为空也顺便兜底。
func (s *State) RememberCFToken(domain, token string) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return
	}
	if s.Settings.CFDomainTokens == nil {
		s.Settings.CFDomainTokens = map[string]string{}
	}
	d := strings.ToLower(strings.TrimSpace(domain))
	if d != "" {
		s.Settings.CFDomainTokens[d] = tok
	}
	if strings.TrimSpace(s.Settings.CFAPIToken) == "" {
		s.Settings.CFAPIToken = tok
	}
}

// Normalize 清洗历史/录入时的字段拼写、空加密方式、路径格式与域名级 CF Token。
func (s *State) Normalize() {
	if strings.TrimSpace(s.Settings.DefaultCore) == "" {
		s.Settings.DefaultCore = "xray"
	}
	if strings.TrimSpace(s.Settings.ReverseProxy) == "" {
		s.Settings.ReverseProxy = "caddy"
	}
	if strings.TrimSpace(s.Settings.SubPath) == "" {
		s.Settings.SubPath = "/sub"
	} else if !strings.HasPrefix(s.Settings.SubPath, "/") {
		s.Settings.SubPath = "/" + s.Settings.SubPath
	}
	if s.Settings.CFDomainTokens == nil {
		s.Settings.CFDomainTokens = map[string]string{}
	}

	if s.Nodes == nil {
		s.Nodes = []Node{}
	}

	for i := range s.Nodes {
		n := &s.Nodes[i]
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		switch proto {
		case "shdowsocks", "shadowscoks", "ss":
			proto = "shadowsocks"
		}
		n.Protocol = proto

		transport := strings.ToLower(strings.TrimSpace(n.Transport))
		n.Transport = transport

		path := strings.TrimSpace(n.Path)
		if path != "" && transport != "grpc" && !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		n.Path = path

		targetDomain := strings.ToLower(strings.TrimSpace(n.ACMEDomain))
		if targetDomain == "" {
			targetDomain = strings.ToLower(strings.TrimSpace(n.Domain))
		}
		if strings.TrimSpace(n.CFAPIToken) != "" {
			s.RememberCFToken(targetDomain, n.CFAPIToken)
		} else if n.ACMEEnabled || proto == "hysteria2" {
			if tok := s.LookupCFToken(targetDomain); tok != "" {
				n.CFAPIToken = tok
			}
		}

		if n.Protocol == "shadowsocks" {
			n.Method = strings.TrimSpace(n.Method)
			if n.Method == "" {
				n.Method = DefaultSSMethod
			}
			if strings.TrimSpace(n.Password) == "" && strings.HasPrefix(n.Method, "2022-") {
				n.Password = genSS2022Key()
			}
			if strings.TrimSpace(n.Core) == "" {
				n.Core = "sing-box"
			}
		}
	}
}

func Load() (*State, error) {
	data, err := os.ReadFile(StatePath)
	if os.IsNotExist(err) {
		s := DefaultState()
		_ = s.Save()
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	s.Normalize()
	return &s, nil
}

func (s *State) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.Normalize()

	if err := os.MkdirAll(filepath.Dir(StatePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, StatePath)
}

// CheckPortConflict 检查端口是否已被已启用节点占用
func (s *State) CheckPortConflict(port int, excludeID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, n := range s.Nodes {
		if !n.Enabled || n.ID == excludeID {
			continue
		}
		if n.Port == port {
			return true
		}
	}
	return false
}
