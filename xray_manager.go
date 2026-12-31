package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func GenerateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func GenerateRealityKeyPair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	privB64 = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	return privB64, pubB64, nil
}

func GenerateShortID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func BuildXrayServerConfig(db PanelDatabase) (string, error) {
	now := time.Now().UnixMilli()
	var inbounds []any

	for _, inb := range db.Inbounds {
		if !inb.Enabled {
			continue
		}
		var activeClients []ClientConfig
		for _, c := range inb.Clients {
			if !c.Enabled {
				continue
			}
			if c.ExpiryMs > 0 && c.ExpiryMs < now {
				continue
			}
			if c.TotalGB > 0 && (c.UpBytes+c.DownBytes) >= c.TotalGB*1024*1024*1024 {
				continue
			}
			activeClients = append(activeClients, c)
		}

		var settings map[string]any
		switch strings.ToLower(inb.Protocol) {
		case "vless":
			var cl []any
			for _, c := range activeClients {
				entry := map[string]any{
					"id":    c.ID,
					"email": c.Email,
				}
				if c.Flow != "" && (strings.EqualFold(inb.Network, "tcp") || inb.Network == "") {
					entry["flow"] = c.Flow
				}
				cl = append(cl, entry)
			}
			settings = map[string]any{
				"clients":    cl,
				"decryption": "none",
			}
		case "vmess":
			var cl []any
			for _, c := range activeClients {
				cl = append(cl, map[string]any{
					"id":    c.ID,
					"email": c.Email,
				})
			}
			settings = map[string]any{"clients": cl}
		case "trojan":
			var cl []any
			for _, c := range activeClients {
				cl = append(cl, map[string]any{
					"password": c.ID,
					"email":    c.Email,
				})
			}
			settings = map[string]any{"clients": cl}
		case "shadowsocks":
			method := inb.Method
			if method == "" {
				method = "aes-256-gcm"
			}
			var cl []any
			for _, c := range activeClients {
				cl = append(cl, map[string]any{
					"password": c.ID,
					"email":    c.Email,
				})
			}
			settings = map[string]any{
				"method":  method,
				"clients": cl,
				"network": "tcp,udp",
			}
		default:
			continue
		}

		listen := inb.Listen
		if listen == "" {
			listen = "0.0.0.0"
		}
		netType := strings.ToLower(inb.Network)
		if netType == "" {
			netType = "tcp"
		}
		sec := strings.ToLower(inb.Security)
		if sec == "" {
			sec = "none"
		}

		stream := map[string]any{
			"network":  netType,
			"security": sec,
		}
		switch netType {
		case "ws":
			ws := map[string]any{}
			if inb.Path != "" {
				ws["path"] = inb.Path
			}
			if inb.Host != "" {
				ws["host"] = inb.Host
			}
			stream["wsSettings"] = ws
		case "grpc":
			grpc := map[string]any{}
			if inb.Path != "" {
				grpc["serviceName"] = inb.Path
			}
			stream["grpcSettings"] = grpc
		case "xhttp":
			xh := map[string]any{}
			if inb.Path != "" {
				xh["path"] = inb.Path
			}
			if inb.Host != "" {
				xh["host"] = inb.Host
			}
			stream["xhttpSettings"] = xh
		case "httpupgrade":
			hu := map[string]any{}
			if inb.Path != "" {
				hu["path"] = inb.Path
			}
			if inb.Host != "" {
				hu["host"] = inb.Host
			}
			stream["httpupgradeSettings"] = hu
		}

		if sec == "reality" {
			target := inb.Reality.Dest
			if target == "" {
				target = "www.google.com:443"
			}
			sniList := inb.Reality.ServerNames
			if len(sniList) == 0 {
				sniList = []string{strings.Split(target, ":")[0]}
			}
			shortIDs := inb.Reality.ShortIDs
			if len(shortIDs) == 0 {
				shortIDs = []string{""}
			}
			stream["realitySettings"] = map[string]any{
				"show":        false,
				"target":      target,
				"xver":        0,
				"serverNames": sniList,
				"privateKey":  inb.Reality.PrivateKey,
				"shortIds":    shortIDs,
			}
		} else if sec == "tls" && inb.TLS.CertFile != "" && inb.TLS.KeyFile != "" {
			stream["tlsSettings"] = map[string]any{
				"serverName": inb.TLS.ServerName,
				"certificates": []any{
					map[string]any{
						"certificateFile": inb.TLS.CertFile,
						"keyFile":         inb.TLS.KeyFile,
					},
				},
			}
		}

		tag := inb.Tag
		if tag == "" {
			tag = fmt.Sprintf("inbound-%d", inb.Port)
		}

		inbounds = append(inbounds, map[string]any{
			"tag":            tag,
			"listen":         listen,
			"port":           inb.Port,
			"protocol":       strings.ToLower(inb.Protocol),
			"settings":       settings,
			"streamSettings": stream,
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		})
	}

	inbounds = append(inbounds, map[string]any{
		"tag":      "api",
		"listen":   "127.0.0.1",
		"port":     10085,
		"protocol": "dokodemo-door",
		"settings": map[string]any{"address": "127.0.0.1"},
	})

	var outbounds []any
	defaultOutboundTag := "direct"
	for _, ob := range db.Outbounds {
		if !ob.Enabled {
			continue
		}
		if ob.IsDefault {
			defaultOutboundTag = ob.Tag
		}
		outbounds = append(outbounds, buildServerOutboundJSON(ob))
	}
	outbounds = append(outbounds,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	)

	rules := []any{
		map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		},
		map[string]any{
			"type":        "field",
			"outboundTag": "block",
			"ip":          []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"},
		},
	}
	if db.Settings.BlockTorrent {
		rules = append(rules, map[string]any{
			"type":        "field",
			"outboundTag": "block",
			"protocol":    []string{"bittorrent"},
		})
	}
	if db.Settings.BlockSpamPorts {
		rules = append(rules, map[string]any{
			"type":        "field",
			"outboundTag": "block",
			"port":        "25,465,587,135,137-139,445",
		})
	}
	if db.Settings.BlockAds {
		rules = append(rules, map[string]any{
			"type":        "field",
			"outboundTag": "block",
			"domain":      []string{"domain:doubleclick.net", "domain:googlesyndication.com", "domain:googleadservices.com", "domain:ads.facebook.com", "domain:adservice.google.com"},
		})
	}
	if db.Settings.BypassRU {
		rules = append(rules,
			map[string]any{
				"type":        "field",
				"outboundTag": "direct",
				"domain": []string{
					"domain:.ru", "domain:.su", "domain:.xn--p1ai",
					"domain:yandex.ru", "domain:ya.ru", "domain:vk.com", "domain:ok.ru",
					"domain:mail.ru", "domain:sberbank.ru", "domain:tbank.ru", "domain:gosuslugi.ru",
					"domain:ozon.ru", "domain:wildberries.ru", "domain:avito.ru", "domain:kinopoisk.ru",
				},
			},
			map[string]any{
				"type":        "field",
				"outboundTag": "direct",
				"ip":          []string{"geoip:ru"},
			},
		)
	}
	for _, rr := range db.RoutingRules {
		if !rr.Enabled || rr.OutboundTag == "" {
			continue
		}
		ruleMap := map[string]any{
			"type":        "field",
			"outboundTag": rr.OutboundTag,
		}
		if len(rr.Domains) > 0 {
			ruleMap["domain"] = rr.Domains
		}
		if len(rr.IPs) > 0 {
			ruleMap["ip"] = rr.IPs
		}
		if len(rr.Domains) > 0 || len(rr.IPs) > 0 {
			rules = append(rules, ruleMap)
		}
	}
	if defaultOutboundTag != "direct" {
		rules = append(rules, map[string]any{
			"type":        "field",
			"outboundTag": defaultOutboundTag,
			"network":     []string{"tcp", "udp"},
		})
	}

	cfg := map[string]any{
		"log":   map[string]any{"loglevel": "warning"},
		"stats": map[string]any{},
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"StatsService"},
		},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPIfNonMatch",
			"rules":          rules,
		},
	}

	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), err
}

func buildServerOutboundJSON(ob OutboundConfig) map[string]any {
	proto := strings.ToLower(ob.Protocol)
	switch proto {
	case "freedom":
		return map[string]any{"tag": ob.Tag, "protocol": "freedom"}
	case "blackhole":
		return map[string]any{"tag": ob.Tag, "protocol": "blackhole"}
	case "vless":
		s := map[string]any{"address": ob.Address, "port": ob.Port, "id": ob.UUIDOrPass, "encryption": "none"}
		if ob.Flow != "" {
			s["flow"] = ob.Flow
		}
		return map[string]any{"tag": ob.Tag, "protocol": "vless", "settings": s, "streamSettings": buildOutboundStreamJSON(ob)}
	case "vmess":
		return map[string]any{"tag": ob.Tag, "protocol": "vmess", "settings": map[string]any{"address": ob.Address, "port": ob.Port, "id": ob.UUIDOrPass, "security": "auto"}, "streamSettings": buildOutboundStreamJSON(ob)}
	case "trojan":
		return map[string]any{"tag": ob.Tag, "protocol": "trojan", "settings": map[string]any{"address": ob.Address, "port": ob.Port, "password": ob.UUIDOrPass}, "streamSettings": buildOutboundStreamJSON(ob)}
	case "shadowsocks":
		m := ob.Method
		if m == "" {
			m = "aes-256-gcm"
		}
		return map[string]any{"tag": ob.Tag, "protocol": "shadowsocks", "settings": map[string]any{"address": ob.Address, "port": ob.Port, "method": m, "password": ob.UUIDOrPass}}
	case "socks":
		return map[string]any{"tag": ob.Tag, "protocol": "socks", "settings": map[string]any{"address": ob.Address, "port": ob.Port}}
	default:
		return map[string]any{"tag": ob.Tag, "protocol": "freedom"}
	}
}

func buildOutboundStreamJSON(ob OutboundConfig) map[string]any {
	netType := strings.ToLower(ob.Network)
	if netType == "" {
		netType = "tcp"
	}
	sec := strings.ToLower(ob.Security)
	if sec == "" {
		sec = "none"
	}
	ss := map[string]any{"network": netType, "security": sec}
	if netType == "ws" {
		ss["wsSettings"] = map[string]any{"path": ob.Path, "host": ob.Host}
	} else if netType == "grpc" {
		ss["grpcSettings"] = map[string]any{"serviceName": ob.Path}
	} else if netType == "xhttp" {
		ss["xhttpSettings"] = map[string]any{"path": ob.Path, "host": ob.Host}
	}
	if sec == "tls" {
		sni := ob.SNI
		if sni == "" {
			sni = ob.Address
		}
		ss["tlsSettings"] = map[string]any{"serverName": sni}
	} else if sec == "reality" {
		fp := ob.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		ss["realitySettings"] = map[string]any{"serverName": ob.SNI, "fingerprint": fp, "publicKey": ob.PublicKey, "shortId": ob.ShortID, "spiderX": "/"}
	}
	if ob.Sockopt {
		ss["sockopt"] = map[string]any{"tcpKeepAliveInterval": 15, "tcpFastOpen": true}
	}
	return ss
}

func BuildClientShareURI(inb InboundConfig, c ClientConfig, host string) string {
	if host == "" {
		host = "YOUR_SERVER_IP"
	}
	remark := url.PathEscape(fmt.Sprintf("%s-%s", inb.Remark, c.Email))
	netType := strings.ToLower(inb.Network)
	if netType == "" {
		netType = "tcp"
	}
	sec := strings.ToLower(inb.Security)
	if sec == "" {
		sec = "none"
	}

	switch strings.ToLower(inb.Protocol) {
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("type", netType)
		q.Set("security", sec)
		if inb.Path != "" {
			q.Set("path", inb.Path)
		}
		if inb.Host != "" {
			q.Set("host", inb.Host)
		}
		if c.Flow != "" && netType == "tcp" {
			q.Set("flow", c.Flow)
		}
		if sec == "reality" {
			sni := "www.cloudflare.com"
			if len(inb.Reality.ServerNames) > 0 {
				sni = inb.Reality.ServerNames[0]
			}
			sid := ""
			if len(inb.Reality.ShortIDs) > 0 {
				sid = inb.Reality.ShortIDs[0]
			}
			fp := inb.Reality.Fingerprint
			if fp == "" {
				fp = "chrome"
			}
			q.Set("sni", sni)
			q.Set("fp", fp)
			q.Set("pbk", inb.Reality.PublicKey)
			q.Set("sid", sid)
		} else if sec == "tls" && inb.TLS.ServerName != "" {
			q.Set("sni", inb.TLS.ServerName)
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", c.ID, host, inb.Port, q.Encode(), remark)
	case "vmess":
		obj := map[string]any{
			"v":    "2",
			"ps":   fmt.Sprintf("%s-%s", inb.Remark, c.Email),
			"add":  host,
			"port": inb.Port,
			"id":   c.ID,
			"aid":  "0",
			"net":  netType,
			"type": "none",
			"host": inb.Host,
			"path": inb.Path,
			"tls":  sec,
			"sni":  inb.TLS.ServerName,
		}
		b, _ := json.Marshal(obj)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	case "trojan":
		q := url.Values{}
		q.Set("type", netType)
		q.Set("security", sec)
		if inb.TLS.ServerName != "" {
			q.Set("sni", inb.TLS.ServerName)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", c.ID, host, inb.Port, q.Encode(), remark)
	case "shadowsocks":
		method := inb.Method
		if method == "" {
			method = "aes-256-gcm"
		}
		cred := base64.StdEncoding.EncodeToString([]byte(method + ":" + c.ID))
		return fmt.Sprintf("ss://%s@%s:%d#%s", cred, host, inb.Port, remark)
	default:
		return ""
	}
}

type XrayManager struct {
	mu          sync.Mutex
	store       *AtomicStore
	dataDir     string
	xrayPath    string
	cmd         *exec.Cmd
	running     bool
	startedAt   int64
	restarts    int
	lastError   string
	logs        []PanelLog
	stopWatch   chan struct{}
}

func NewXrayManager(store *AtomicStore, dataDir string) *XrayManager {
	binName := "xray"
	if runtime.GOOS == "windows" {
		binName = "xray.exe"
	}
	m := &XrayManager{
		store:    store,
		dataDir:  dataDir,
		xrayPath: filepath.Join(dataDir, binName),
	}
	m.addLog("INFO", "Spy-UI XrayManager initialized")
	return m
}

func (m *XrayManager) addLog(level, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.logs) >= 250 {
		m.logs = m.logs[1:]
	}
	m.logs = append(m.logs, PanelLog{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	})
}

func (m *XrayManager) ensureBinary() error {
	if _, err := os.Stat(m.xrayPath); err == nil {
		return nil
	}
	if p, err := exec.LookPath(filepath.Base(m.xrayPath)); err == nil {
		m.xrayPath = p
		return nil
	}

	assetName := "Xray-linux-64.zip"
	if runtime.GOOS == "windows" {
		assetName = "Xray-windows-64.zip"
	} else if runtime.GOARCH == "arm64" {
		assetName = "Xray-linux-arm64-v8a.zip"
	}
	dlURL := "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/" + assetName
	m.addLog("INFO", "Downloading Xray-core v26.12.22 ("+assetName+")...")
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(dlURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d downloading xray", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	target := filepath.Base(m.xrayPath)
	found := false
	for _, f := range zr.File {
		base := filepath.Base(f.Name)
		if strings.EqualFold(base, target) || strings.EqualFold(base, "geoip.dat") || strings.EqualFold(base, "geosite.dat") {
			destPath := filepath.Join(m.dataDir, base)
			if strings.EqualFold(base, target) {
				destPath = m.xrayPath
				found = true
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				_ = rc.Close()
				return err
			}
			_, copyErr := io.Copy(out, rc)
			_ = out.Close()
			_ = rc.Close()
			if copyErr != nil {
				return copyErr
			}
		}
	}
	if found {
		m.addLog("INFO", "Xray-core v26.12.22 + geoip/geosite installed")
		return nil
	}
	return fmt.Errorf("binary %s not found in archive", target)
}

func (m *XrayManager) StartOrRestart() error {
	m.Stop()
	if err := m.ensureBinary(); err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		m.addLog("ERROR", err.Error())
		return err
	}

	db := m.store.Snapshot()
	cfgJSON, err := BuildXrayServerConfig(db)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(m.dataDir, "xray-server.json")
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		return err
	}

	cmd := exec.Command(m.xrayPath, "run", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+m.dataDir)
	var stderr bytes.Buffer
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		m.mu.Lock()
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}

	go func() {
		if stdout == nil {
			return
		}
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if txt := strings.TrimSpace(sc.Text()); txt != "" {
				m.addLog("INFO", "xray: "+txt)
			}
		}
	}()

	time.Sleep(500 * time.Millisecond)
	if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = "xray exited immediately"
		}
		m.mu.Lock()
		m.lastError = msg
		m.running = false
		m.mu.Unlock()
		m.addLog("ERROR", msg)
		return fmt.Errorf("%s", msg)
	}

	m.mu.Lock()
	m.cmd = cmd
	m.running = true
	m.startedAt = time.Now().UnixMilli()
	m.lastError = ""
	stopCh := make(chan struct{})
	m.stopWatch = stopCh
	m.mu.Unlock()

	m.addLog("INFO", "Xray server core started cleanly")
	go m.watchProcess(cmd, stopCh)
	go m.pollTrafficStats(stopCh)
	return nil
}

func (m *XrayManager) pollTrafficStats(stopCh chan struct{}) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			out, err := exec.Command(m.xrayPath, "api", "statsquery", "--server=127.0.0.1:10085", "-reset").Output()
			if err != nil || len(out) == 0 {
				continue
			}
			var parsed struct {
				Stat []struct {
					Name  string `json:"name"`
					Value int64  `json:"value"`
				} `json:"stat"`
			}
			if err := json.Unmarshal(out, &parsed); err != nil {
				continue
			}
			upMap := map[string]int64{}
			downMap := map[string]int64{}
			for _, st := range parsed.Stat {
				// user>>>email>>>traffic>>>uplink
				parts := strings.Split(st.Name, ">>>")
				if len(parts) == 4 && parts[0] == "user" && parts[2] == "traffic" {
					if parts[3] == "uplink" {
						upMap[parts[1]] += st.Value
					} else if parts[3] == "downlink" {
						downMap[parts[1]] += st.Value
					}
				}
			}
			if len(upMap) > 0 || len(downMap) > 0 {
				_ = m.store.Update(func(db *PanelDatabase) error {
					for i := range db.Inbounds {
						for j := range db.Inbounds[i].Clients {
							email := db.Inbounds[i].Clients[j].Email
							db.Inbounds[i].Clients[j].UpBytes += upMap[email]
							db.Inbounds[i].Clients[j].DownBytes += downMap[email]
						}
					}
					return nil
				})
			}
		}
	}
}

func (m *XrayManager) watchProcess(cmd *exec.Cmd, stopCh chan struct{}) {
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	select {
	case <-stopCh:
		return
	case err := <-done:
		m.mu.Lock()
		m.running = false
		m.restarts++
		m.lastError = fmt.Sprintf("xray exited (%v), watchdog restarting...", err)
		m.mu.Unlock()
		m.addLog("WARN", "Watchdog detected Xray exit; restarting in 2s...")
		time.Sleep(2 * time.Second)
		_ = m.StartOrRestart()
	}
}

func (m *XrayManager) Stop() {
	m.mu.Lock()
	if m.stopWatch != nil {
		close(m.stopWatch)
		m.stopWatch = nil
	}
	cmd := m.cmd
	m.cmd = nil
	m.running = false
	m.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

func (m *XrayManager) Status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{
		"running":   m.running,
		"startedAt": m.startedAt,
		"restarts":  m.restarts,
		"lastError": m.lastError,
		"logs":      m.logs,
	}
}
