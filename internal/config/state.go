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
	DefaultCore  string `json:"default_core"`
	ReverseProxy string `json:"reverse_proxy"`
	SubToken     string `json:"sub_token"`
	SubPath      string `json:"sub_path"`
	GHProxy      string `json:"gh_proxy"`
	AutoBackup   bool   `json:"auto_backup"`
}

type Node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Core      string `json:"core"`
	Transport string `json:"transport"`
	Mode      string `json:"mode"`
	Enabled   bool   `json:"enabled"`

	Listen    string `json:"listen"`
	Port      int    `json:"port"`
	Path      string `json:"path"`
	XHTTPMode string `json:"xhttp_mode"`
	Domain    string `json:"domain"`
	SNI       string `json:"sni"`

	Security          string `json:"security"`
	Flow              string `json:"flow"`
	RealityDest       string `json:"reality_dest"`
	RealityServerName string `json:"reality_server_name"`
	RealityPrivateKey string `json:"reality_private_key"`
	RealityPublicKey  string `json:"reality_public_key"`
	RealityShortID    string `json:"reality_short_id"`
	Fingerprint       string `json:"fingerprint"`

	UUID           string `json:"uuid"`
	Password       string `json:"password"`
	Method         string `json:"method"`
	TLSType        string `json:"tls_type"`
	SkipCertVerify *bool  `json:"skip_cert_verify"`
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`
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
