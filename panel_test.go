package main

import (
	"strings"
	"testing"
)

func TestRealityKeygenAndServerConfig(t *testing.T) {
	priv, pub, err := GenerateRealityKeyPair()
	if err != nil || priv == "" || pub == "" {
		t.Fatalf("keygen failed: %v", err)
	}
	uuid := GenerateUUID()
	if len(uuid) < 32 {
		t.Fatalf("invalid uuid: %s", uuid)
	}

	inb := InboundConfig{
		ID:       "1",
		Remark:   "SpyNode",
		Port:     443,
		Protocol: "vless",
		Network:  "tcp",
		Security: "reality",
		Enabled:  true,
		Reality: RealityConfig{
			Dest:        "www.google.com:443",
			ServerNames: []string{"www.google.com"},
			PrivateKey:  priv,
			PublicKey:   pub,
			ShortIDs:    []string{"01ab"},
		},
		Clients: []ClientConfig{{
			ID:      uuid,
			Email:   "user1",
			Flow:    "xtls-rprx-vision",
			Enabled: true,
			SubID:   "sub123",
		}},
	}

	cfg, err := BuildXrayServerConfig(PanelDatabase{Inbounds: []InboundConfig{inb}})
	if err != nil {
		t.Fatalf("BuildXrayServerConfig failed: %v", err)
	}
	if !strings.Contains(cfg, `"realitySettings"`) || !strings.Contains(cfg, uuid) {
		t.Fatalf("unexpected server config: %s", cfg)
	}

	uri := BuildClientShareURI(inb, inb.Clients[0], "1.2.3.4")
	if !strings.HasPrefix(uri, "vless://"+uuid+"@1.2.3.4:443") || !strings.Contains(uri, "pbk="+pub) {
		t.Fatalf("unexpected share uri: %s", uri)
	}
}
