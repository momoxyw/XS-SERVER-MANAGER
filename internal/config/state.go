package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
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

func isValidSS2022Key(method, password string) bool {
	pw := strings.TrimSpace(password)
	if pw == "" {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(pw)
	if err != nil {
		return false
	}
	switch {
	case strings.Contains(method, "128"):
		return len(raw) == 16
	case strings.Contains(method, "256"):
		return len(raw) == 32
	default:
		return len(raw) == 32
	}
}

func normalizeDomainKey(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	d = strings.TrimPrefix(d, "*.")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	return strings.TrimSuffix(d, ".")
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

func (s *State) lookupCFTokenLocked(domain string) string {
	d := normalizeDomainKey(domain)
	if d != "" {
		if s.Settings.CFDomainTokens != nil {
			if tok := strings.TrimSpace(s.Settings.CFDomainTokens[d]); tok != "" {
				return tok
			}
		}
		return ""
	}
	return strings.TrimSpace(s.Settings.CFAPIToken)
}

func (s *State) rememberCFTokenLocked(domain, token string) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return
	}
	if s.Settings.CFDomainTokens == nil {
		s.Settings.CFDomainTokens = map[string]string{}
	}
	d := normalizeDomainKey(domain)
	if d != "" {
		s.Settings.CFDomainTokens[d] = tok
		return
	}
	if strings.TrimSpace(s.Settings.CFAPIToken) == "" {
		s.Settings.CFAPIToken = tok
	}
}

// LookupCFToken 按域名查找已记忆的 Cloudflare API Token；未命中时仅在域名为空时回退全局 Token。
func (s *State) LookupCFToken(domain string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookupCFTokenLocked(domain)
}

// RememberCFToken 记录域名对应的 Cloudflare API Token，避免无域名时污染全局 Token。
func (s *State) RememberCFToken(domain, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rememberCFTokenLocked(domain, token)
}

func (s *State) normalizeLocked() {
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

		acmeDomain := strings.TrimSpace(n.ACMEDomain)
		if acmeDomain != "" {
			n.ACMEDomain = acmeDomain
			if strings.TrimSpace(n.SNI) == "" && (n.ACMEEnabled || proto == "hysteria2" || proto == "anytls") {
				n.SNI = acmeDomain
			}
		}

		if n.ACMEEnabled && strings.TrimSpace(n.ACMEEmail) == "" && strings.TrimSpace(s.Settings.ACMEEmail) != "" {
			n.ACMEEmail = strings.TrimSpace(s.Settings.ACMEEmail)
		}

		targetDomain := normalizeDomainKey(n.ACMEDomain)
		if targetDomain == "" {
			targetDomain = normalizeDomainKey(n.Domain)
		}
		if strings.TrimSpace(n.CFAPIToken) != "" {
			s.rememberCFTokenLocked(targetDomain, n.CFAPIToken)
		} else if n.ACMEEnabled || proto == "hysteria2" || proto == "anytls" {
			if tok := s.lookupCFTokenLocked(targetDomain); tok != "" {
				n.CFAPIToken = tok
			} else if fallback := strings.TrimSpace(s.Settings.CFAPIToken); fallback != "" {
				n.CFAPIToken = fallback
			}
		}

		if n.Protocol == "shadowsocks" {
			n.Method = strings.TrimSpace(n.Method)
			if n.Method == "" {
				n.Method = DefaultSSMethod
			}
			if strings.HasPrefix(n.Method, "2022-") && !isValidSS2022Key(n.Method, n.Password) {
				n.Password = genSS2022Key()
			}
			if strings.TrimSpace(n.Core) == "" {
				n.Core = "sing-box"
			}
		}
	}
}

// Normalize 清洗历史/录入时的字段拼写、SS-2022 密钥合法性、路径格式与域名级 CF Token。
func (s *State) Normalize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.normalizeLocked()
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

	s.normalizeLocked()

	if err := os.MkdirAll(filepath.Dir(StatePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d.%d", StatePath, os.Getpid(), time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, StatePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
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
