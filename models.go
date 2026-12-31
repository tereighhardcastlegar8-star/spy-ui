package main

type ClientConfig struct {
	ID         string `json:"id"`
	Email      string `json:"email"`
	Flow       string `json:"flow"`
	TotalGB    int64  `json:"totalGB"`
	UpBytes    int64  `json:"upBytes"`
	DownBytes  int64  `json:"downBytes"`
	ExpiryMs   int64  `json:"expiryTime"`
	Enabled    bool   `json:"enable"`
	SubID      string `json:"subId"`
}

type RealityConfig struct {
	Dest        string   `json:"dest"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	PublicKey   string   `json:"publicKey"`
	ShortIDs    []string `json:"shortIds"`
	Fingerprint string   `json:"fingerprint"`
	SpiderX     string   `json:"spiderX"`
}

type TlsConfig struct {
	ServerName string `json:"serverName"`
	CertFile   string `json:"certFile"`
	KeyFile    string `json:"keyFile"`
}

type InboundConfig struct {
	ID              string         `json:"id"`
	Remark          string         `json:"remark"`
	Tag             string         `json:"tag"`
	Listen          string         `json:"listen"`
	Port            int            `json:"port"`
	Protocol        string         `json:"protocol"` // vless, vmess, trojan, shadowsocks
	Network         string         `json:"network"`  // tcp, ws, grpc, xhttp, httpupgrade
	Security        string         `json:"security"` // none, tls, reality
	Path            string         `json:"path"`
	Host            string         `json:"host"`
	Method          string         `json:"method"` // for shadowsocks
	SniffingEnabled bool           `json:"sniffingEnabled"`
	Enabled         bool           `json:"enable"`
	Reality         RealityConfig  `json:"reality"`
	TLS             TlsConfig      `json:"tls"`
	Clients         []ClientConfig `json:"clients"`
	CreatedAt       int64          `json:"createdAt"`
}

type OutboundConfig struct {
	ID          string `json:"id"`
	Tag         string `json:"tag"`
	Protocol    string `json:"protocol"` // vless, vmess, trojan, shadowsocks, socks, freedom, blackhole
	Address     string `json:"address"`
	Port        int    `json:"port"`
	UUIDOrPass  string `json:"uuidOrPass"`
	Flow        string `json:"flow"`
	Network     string `json:"network"`
	Security    string `json:"security"`
	SNI         string `json:"sni"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	Fingerprint string `json:"fingerprint"`
	Method      string `json:"method"`
	Sockopt     bool   `json:"sockopt"`
	IsDefault   bool   `json:"isDefault"`
	Enabled     bool   `json:"enable"`
	LatencyMs   *int64 `json:"latencyMs,omitempty"`
}

type RoutingRule struct {
	ID          string   `json:"id"`
	Remark      string   `json:"remark"`
	Domains     []string `json:"domains"`
	IPs         []string `json:"ips"`
	OutboundTag string   `json:"outboundTag"`
	Enabled     bool     `json:"enable"`
}

type PanelSettings struct {
	ListenPort     int    `json:"listenPort"`
	Username       string `json:"username"`
	PasswordHash   string `json:"passwordHash"`
	SessionSecret  string `json:"sessionSecret"`
	ServerHost     string `json:"serverHost"`
	Language       string `json:"language"`
	BlockAds       bool   `json:"blockAds"`
	BlockTorrent   bool   `json:"blockTorrent"`
	BypassRU       bool   `json:"bypassRU"`
	BlockSpamPorts bool   `json:"blockSpamPorts"`
}

type PanelDatabase struct {
	Settings     PanelSettings    `json:"settings"`
	Inbounds     []InboundConfig  `json:"inbounds"`
	Outbounds    []OutboundConfig `json:"outbounds"`
	RoutingRules []RoutingRule    `json:"routingRules"`
}

type PanelLog struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}
