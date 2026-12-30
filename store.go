package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type AtomicStore struct {
	mu       sync.RWMutex
	dataDir  string
	dbPath   string
	db       PanelDatabase
}

func hashPassword(pw string) string {
	sum := sha256.Sum256([]byte("spyui::" + pw))
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewAtomicStore(dataDir string) (*AtomicStore, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &AtomicStore{
		dataDir: dataDir,
		dbPath:  filepath.Join(dataDir, "spy-ui.db.json"),
		db: PanelDatabase{
			Settings: PanelSettings{
				ListenPort:    2053,
				Username:      "admin",
				PasswordHash:  hashPassword("admin"),
				SessionSecret: randomHex(32),
				ServerHost:    "",
				Language:      "ar",
			},
			Inbounds: []InboundConfig{},
		},
	}
	s.load()
	return s, nil
}

func (s *AtomicStore) load() {
	b, err := os.ReadFile(s.dbPath)
	if err != nil {
		_ = s.saveLocked()
		return
	}
	var loaded PanelDatabase
	if err := json.Unmarshal(b, &loaded); err == nil {
		if loaded.Settings.ListenPort <= 0 {
			loaded.Settings.ListenPort = 2053
		}
		if loaded.Settings.Username == "" {
			loaded.Settings.Username = "admin"
		}
		if loaded.Settings.PasswordHash == "" {
			loaded.Settings.PasswordHash = hashPassword("admin")
		}
		if loaded.Settings.SessionSecret == "" {
			loaded.Settings.SessionSecret = randomHex(32)
		}
		if loaded.Settings.Language == "" {
			loaded.Settings.Language = "ar"
		}
		s.db = loaded
	}
}

func (s *AtomicStore) saveLocked() error {
	b, err := json.MarshalIndent(s.db, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := s.dbPath + ".tmp"
	if err := os.WriteFile(tmpPath, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, s.dbPath)
}

func (s *AtomicStore) Snapshot() PanelDatabase {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, _ := json.Marshal(s.db)
	var copyDB PanelDatabase
	_ = json.Unmarshal(b, &copyDB)
	return copyDB
}

func (s *AtomicStore) Update(fn func(db *PanelDatabase) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.db); err != nil {
		return err
	}
	return s.saveLocked()
}

func nowMs() int64 {
	return time.Now().UnixMilli()
}
