package main

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed ui/index.html
var dashboardHTML []byte

func signSession(secret, username string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(username))
	return username + "." + hex.EncodeToString(mac.Sum(nil))
}

func verifySession(secret, token string) bool {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return false
	}
	expected := signSession(secret, parts[0])
	return hmac.Equal([]byte(token), []byte(expected))
}

func main() {
	defaultDir := "/etc/spy-ui"
	if runtime.GOOS == "windows" {
		if cfg, err := os.UserConfigDir(); err == nil {
			defaultDir = filepath.Join(cfg, "SpyUI")
		}
	} else if os.Geteuid() != 0 {
		if home, err := os.UserHomeDir(); err == nil {
			defaultDir = filepath.Join(home, ".spy-ui")
		}
	}

	dataDir := flag.String("data", defaultDir, "Data directory for Spy-UI")
	portOverride := flag.Int("port", 0, "Override panel listen port")
	flag.Parse()

	store, err := NewAtomicStore(*dataDir)
	if err != nil {
		log.Fatalf("Store init failed: %v", err)
	}
	mgr := NewXrayManager(store, *dataDir)

	if len(store.Snapshot().Inbounds) > 0 {
		go func() { _ = mgr.StartOrRestart() }()
	}

	requireAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			secret := store.Snapshot().Settings.SessionSecret
			authed := false
			if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
				authed = verifySession(secret, strings.TrimPrefix(auth, "Bearer "))
			}
			if !authed {
				if cookie, err := r.Cookie("spyui_session"); err == nil {
					authed = verifySession(secret, cookie.Value)
				}
			}
			if !authed {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			next(w, r)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(dashboardHTML)
	})

	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s := store.Snapshot().Settings
		if body.Username != s.Username || hashPassword(body.Password) != s.PasswordHash {
			http.Error(w, "Invalid username or password", http.StatusUnauthorized)
			return
		}
		token := signSession(s.SessionSecret, s.Username)
		http.SetCookie(w, &http.Cookie{
			Name:     "spyui_session",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   86400 * 7,
		})
		writeJSON(w, map[string]any{"ok": true, "token": token})
	})

	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "spyui_session", Value: "", Path: "/", MaxAge: -1})
		writeJSON(w, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/status", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		db := store.Snapshot()
		host := db.Settings.ServerHost
		if host == "" {
			host = strings.Split(r.Host, ":")[0]
		}
		totalClients := 0
		type ClientView struct {
			ClientConfig
			ShareURI string `json:"shareUri"`
		}
		type InboundView struct {
			InboundConfig
			Clients []ClientView `json:"clients"`
		}
		var inbViews []InboundView
		for _, inb := range db.Inbounds {
			totalClients += len(inb.Clients)
			var cViews []ClientView
			for _, c := range inb.Clients {
				cViews = append(cViews, ClientView{
					ClientConfig: c,
					ShareURI:     BuildClientShareURI(inb, c, host),
				})
			}
			inbViews = append(inbViews, InboundView{
				InboundConfig: inb,
				Clients:       cViews,
			})
		}
		writeJSON(w, map[string]any{
			"xray":         mgr.Status(),
			"inbounds":     inbViews,
			"outbounds":    db.Outbounds,
			"routingRules": db.RoutingRules,
			"telemetry":    ReadSystemTelemetry(),
			"settings": map[string]any{
				"listenPort":     db.Settings.ListenPort,
				"username":       db.Settings.Username,
				"serverHost":     db.Settings.ServerHost,
				"language":       db.Settings.Language,
				"blockAds":       db.Settings.BlockAds,
				"blockTorrent":   db.Settings.BlockTorrent,
				"bypassRU":       db.Settings.BypassRU,
				"blockSpamPorts": db.Settings.BlockSpamPorts,
			},
			"totalClients": totalClients,
			"memMB":        fmt.Sprintf("%.1f", float64(mem.Alloc)/1024.0/1024.0),
			"os":           runtime.GOOS + "/" + runtime.GOARCH,
		})
	}))

	mux.HandleFunc("/api/gen-reality", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		priv, pub, err := GenerateRealityKeyPair()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"privateKey": priv,
			"publicKey":  pub,
			"shortId":    GenerateShortID(),
			"uuid":       GenerateUUID(),
		})
	}))

	mux.HandleFunc("/api/inbounds", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var inb InboundConfig
			if err := json.NewDecoder(r.Body).Decode(&inb); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			inb.ID = randomHex(8)
			inb.CreatedAt = nowMs()
			inb.Enabled = true
			if inb.Tag == "" {
				inb.Tag = fmt.Sprintf("%s-%d", inb.Protocol, inb.Port)
			}
			if len(inb.Clients) == 0 {
				inb.Clients = []ClientConfig{{
					ID:      GenerateUUID(),
					Email:   "user1",
					Flow:    func() string { if strings.EqualFold(inb.Protocol, "vless") && strings.EqualFold(inb.Security, "reality") { return "xtls-rprx-vision" }; return "" }(),
					Enabled: true,
					SubID:   randomHex(6),
				}}
			} else {
				for i := range inb.Clients {
					if inb.Clients[i].ID == "" {
						inb.Clients[i].ID = GenerateUUID()
					}
					if inb.Clients[i].SubID == "" {
						inb.Clients[i].SubID = randomHex(6)
					}
				}
			}
			if err := store.Update(func(db *PanelDatabase) error {
				db.Inbounds = append(db.Inbounds, inb)
				return nil
			}); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if err := mgr.StartOrRestart(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, inb)

		case http.MethodDelete:
			id := r.URL.Query().Get("id")
			_ = store.Update(func(db *PanelDatabase) error {
				var kept []InboundConfig
				for _, x := range db.Inbounds {
					if x.ID != id {
						kept = append(kept, x)
					}
				}
				db.Inbounds = kept
				return nil
			})
			_ = mgr.StartOrRestart()
			writeJSON(w, map[string]any{"ok": true})
		}
	}))

	mux.HandleFunc("/api/inbounds/toggle", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Inbounds {
				if db.Inbounds[i].ID == id {
					db.Inbounds[i].Enabled = !db.Inbounds[i].Enabled
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/clients/add", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			InboundID string `json:"inboundId"`
			Email     string `json:"email"`
			TotalGB   int64  `json:"totalGB"`
			Days      int64  `json:"days"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		var expiry int64
		if body.Days > 0 {
			expiry = time.Now().Add(time.Duration(body.Days) * 24 * time.Hour).UnixMilli()
		}
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Inbounds {
				if db.Inbounds[i].ID == body.InboundID {
					flow := ""
					if strings.EqualFold(db.Inbounds[i].Protocol, "vless") && strings.EqualFold(db.Inbounds[i].Security, "reality") {
						flow = "xtls-rprx-vision"
					}
					db.Inbounds[i].Clients = append(db.Inbounds[i].Clients, ClientConfig{
						ID:       GenerateUUID(),
						Email:    body.Email,
						Flow:     flow,
						TotalGB:  body.TotalGB,
						ExpiryMs: expiry,
						Enabled:  true,
						SubID:    randomHex(6),
					})
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/clients/toggle", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		inbID := r.URL.Query().Get("inboundId")
		cid := r.URL.Query().Get("clientId")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Inbounds {
				if db.Inbounds[i].ID == inbID {
					for j := range db.Inbounds[i].Clients {
						if db.Inbounds[i].Clients[j].ID == cid {
							db.Inbounds[i].Clients[j].Enabled = !db.Inbounds[i].Clients[j].Enabled
						}
					}
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/clients/delete", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		inbID := r.URL.Query().Get("inboundId")
		cid := r.URL.Query().Get("clientId")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Inbounds {
				if db.Inbounds[i].ID == inbID {
					var kept []ClientConfig
					for _, c := range db.Inbounds[i].Clients {
						if c.ID != cid {
							kept = append(kept, c)
						}
					}
					db.Inbounds[i].Clients = kept
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/outbounds", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var ob OutboundConfig
			if err := json.NewDecoder(r.Body).Decode(&ob); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ob.ID = randomHex(8)
			ob.Enabled = true
			if ob.Tag == "" {
				ob.Tag = fmt.Sprintf("%s-%s", ob.Protocol, randomHex(3))
			}
			_ = store.Update(func(db *PanelDatabase) error {
				if ob.IsDefault {
					for i := range db.Outbounds {
						db.Outbounds[i].IsDefault = false
					}
				}
				db.Outbounds = append(db.Outbounds, ob)
				return nil
			})
			_ = mgr.StartOrRestart()
			writeJSON(w, ob)
		case http.MethodDelete:
			id := r.URL.Query().Get("id")
			_ = store.Update(func(db *PanelDatabase) error {
				var kept []OutboundConfig
				for _, x := range db.Outbounds {
					if x.ID != id {
						kept = append(kept, x)
					}
				}
				db.Outbounds = kept
				return nil
			})
			_ = mgr.StartOrRestart()
			writeJSON(w, map[string]any{"ok": true})
		}
	}))

	mux.HandleFunc("/api/outbounds/toggle", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Outbounds {
				if db.Outbounds[i].ID == id {
					db.Outbounds[i].Enabled = !db.Outbounds[i].Enabled
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/outbounds/default", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Outbounds {
				if db.Outbounds[i].ID == id {
					db.Outbounds[i].IsDefault = !db.Outbounds[i].IsDefault
					if db.Outbounds[i].IsDefault {
						db.Outbounds[i].Enabled = true
					}
				} else {
					db.Outbounds[i].IsDefault = false
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/outbounds/test", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		db := store.Snapshot()
		results := map[string]int64{}
		for _, ob := range db.Outbounds {
			if ob.Address == "" || ob.Port <= 0 {
				continue
			}
			start := time.Now()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ob.Address, ob.Port), 3*time.Second)
			if err == nil {
				_ = conn.Close()
				ms := time.Since(start).Milliseconds()
				if ms < 1 {
					ms = 1
				}
				results[ob.ID] = ms
			}
		}
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.Outbounds {
				if ms, ok := results[db.Outbounds[i].ID]; ok {
					val := ms
					db.Outbounds[i].LatencyMs = &val
				} else {
					db.Outbounds[i].LatencyMs = nil
				}
			}
			return nil
		})
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/xray/restart", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if err := mgr.StartOrRestart(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/rules", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var rr RoutingRule
			if err := json.NewDecoder(r.Body).Decode(&rr); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			rr.ID = randomHex(8)
			rr.Enabled = true
			_ = store.Update(func(db *PanelDatabase) error {
				db.RoutingRules = append(db.RoutingRules, rr)
				return nil
			})
			_ = mgr.StartOrRestart()
			writeJSON(w, rr)
		case http.MethodDelete:
			id := r.URL.Query().Get("id")
			_ = store.Update(func(db *PanelDatabase) error {
				var kept []RoutingRule
				for _, x := range db.RoutingRules {
					if x.ID != id {
						kept = append(kept, x)
					}
				}
				db.RoutingRules = kept
				return nil
			})
			_ = mgr.StartOrRestart()
			writeJSON(w, map[string]any{"ok": true})
		}
	}))

	mux.HandleFunc("/api/rules/toggle", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		_ = store.Update(func(db *PanelDatabase) error {
			for i := range db.RoutingRules {
				if db.RoutingRules[i].ID == id {
					db.RoutingRules[i].Enabled = !db.RoutingRules[i].Enabled
				}
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/backup", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", "attachment; filename=spy-ui-backup.json")
		writeJSON(w, store.Snapshot())
	}))

	mux.HandleFunc("/api/restore", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var restored PanelDatabase
		if err := json.NewDecoder(r.Body).Decode(&restored); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = store.Update(func(db *PanelDatabase) error {
			db.Inbounds = restored.Inbounds
			db.Outbounds = restored.Outbounds
			db.RoutingRules = restored.RoutingRules
			if restored.Settings.ServerHost != "" {
				db.Settings.ServerHost = restored.Settings.ServerHost
			}
			return nil
		})
		_ = mgr.StartOrRestart()
		writeJSON(w, map[string]any{"ok": true})
	}))

	mux.HandleFunc("/api/settings", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ServerHost     string `json:"serverHost"`
			Username       string `json:"username"`
			NewPassword    string `json:"newPassword"`
			Language       string `json:"language"`
			BlockAds       *bool  `json:"blockAds"`
			BlockTorrent   *bool  `json:"blockTorrent"`
			BypassRU       *bool  `json:"bypassRU"`
			BlockSpamPorts *bool  `json:"blockSpamPorts"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		needRestart := false
		_ = store.Update(func(db *PanelDatabase) error {
			if body.ServerHost != "" {
				db.Settings.ServerHost = strings.TrimSpace(body.ServerHost)
			}
			if body.Username != "" {
				db.Settings.Username = strings.TrimSpace(body.Username)
			}
			if body.NewPassword != "" {
				db.Settings.PasswordHash = hashPassword(body.NewPassword)
			}
			if body.Language != "" {
				db.Settings.Language = body.Language
			}
			if body.BlockAds != nil {
				db.Settings.BlockAds = *body.BlockAds
				needRestart = true
			}
			if body.BlockTorrent != nil {
				db.Settings.BlockTorrent = *body.BlockTorrent
				needRestart = true
			}
			if body.BypassRU != nil {
				db.Settings.BypassRU = *body.BypassRU
				needRestart = true
			}
			if body.BlockSpamPorts != nil {
				db.Settings.BlockSpamPorts = *body.BlockSpamPorts
				needRestart = true
			}
			return nil
		})
		if needRestart {
			_ = mgr.StartOrRestart()
		}
		writeJSON(w, map[string]any{"ok": true})
	}))

	// Subscription endpoint compatible with Spy VPN & Happ
	mux.HandleFunc("/sub/", func(w http.ResponseWriter, r *http.Request) {
		subID := strings.TrimPrefix(r.URL.Path, "/sub/")
		db := store.Snapshot()
		host := db.Settings.ServerHost
		if host == "" {
			host = strings.Split(r.Host, ":")[0]
		}
		var links []string
		var up, down, total, expSec int64
		for _, inb := range db.Inbounds {
			if !inb.Enabled {
				continue
			}
			for _, c := range inb.Clients {
				if c.Enabled && (c.SubID == subID || subID == "all") {
					if uri := BuildClientShareURI(inb, c, host); uri != "" {
						links = append(links, uri)
						up += c.UpBytes
						down += c.DownBytes
						if c.TotalGB > 0 {
							total += c.TotalGB * 1024 * 1024 * 1024
						}
						if c.ExpiryMs > 0 {
							expSec = c.ExpiryMs / 1000
						}
					}
				}
			}
		}
		if len(links) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Profile-Title", "Spy-UI")
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", up, down, total, expSec))
		encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
		_, _ = w.Write([]byte(encoded))
	})

	listenPort := store.Snapshot().Settings.ListenPort
	if *portOverride > 0 {
		listenPort = *portOverride
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		mgr.Stop()
		os.Exit(0)
	}()

	addr := fmt.Sprintf(":%d", listenPort)
	log.Printf("Spy-UI Panel listening on http://0.0.0.0%s (data: %s)", addr, *dataDir)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
