package config

import (
	"encoding/json"
	"os"
	"path/filepath"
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

type State struct {
	mu       sync.Mutex `json:"-"`
	Settings Settings   `json:"settings"`
	Nodes    []Node     `json:"nodes"`
}

type Settings struct {
	Domain       string `json:"domain"`
	DefaultCore  string `json:"default_core"`  // xray | sing-box
	ReverseProxy string `json:"reverse_proxy"` // caddy | nginx
	SubToken     string `json:"sub_token"`
	SubPath      string `json:"sub_path"`
	GHProxy      string `json:"gh_proxy"` // 可选 GitHub 加速前缀
	AutoBackup   bool   `json:"auto_backup"`
	ACMEEmail    string `json:"acme_email,omitempty"`
	CFAPIToken   string `json:"cf_api_token,omitempty"`
}

type Node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`  // vless, vmess, trojan, ss, anytls, hysteria2, tuic, shadowtls, naive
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
	Path      string `json:"path"`       // XHTTP/WS/gRPC 路径
	XHTTPMode string `json:"xhttp_mode"` // auto | packet-up | stream-one 等
	Domain    string `json:"domain"`     // 节点域名 (直连域名或 CF 域名)
	SNI       string `json:"sni"`        // TLS SNI

	// 认证与 TLS
	UUID           string `json:"uuid"`
	Password       string `json:"password"`
	Method         string `json:"method"`           // SS 加密方式
	TLSType        string `json:"tls_type"`         // none | origin_ca | acme
	SkipCertVerify *bool  `json:"skip_cert_verify"` // nil 时默认跳过验证
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`

	// sing-box 内置 ACME DNS-01 (Cloudflare)
	ACMEEnabled bool   `json:"acme_enabled,omitempty"`
	ACMEDomain  string `json:"acme_domain,omitempty"`
	ACMEEmail   string `json:"acme_email,omitempty"`
	CFAPIToken  string `json:"cf_api_token,omitempty"`
}

func DefaultState() *State {
	return &State{
		Settings: Settings{
			DefaultCore:  "xray",
			ReverseProxy: "caddy",
			SubPath:      "/sub",
			AutoBackup:   true,
		},
		Nodes: []Node{},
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
	return &s, nil
}

func (s *State) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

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
