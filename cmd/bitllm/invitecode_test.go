package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bitllm-org/bitllm/internal/account"
	"github.com/tyler-smith/go-bip39"
)

// The code names the same account the inviter invited, and damaged or foreign
// codes are refused rather than turned into some other account.
func TestInviteCodeRoundTrip(t *testing.T) {
	entropy, _ := bip39.NewEntropy(128)
	addr := accountFromEntropy(entropy)
	if !account.ValidAddress(addr) {
		t.Fatalf("address %q", addr)
	}
	got, words, err := parseInviteCode("  " + inviteCodePrefix + hex.EncodeToString(entropy) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	key, err := account.KeyFromMnemonic(words)
	if err != nil || account.EthAddress(key.PubKey()) != addr || hex.EncodeToString(got) != hex.EncodeToString(entropy) {
		t.Fatalf("code gives %v, want account %s", err, addr)
	}
	for _, bad := range []string{
		hex.EncodeToString(entropy),                          // no prefix
		inviteCodePrefix + hex.EncodeToString(entropy)[:30],  // cut short
		inviteCodePrefix + hex.EncodeToString(entropy) + "z", // not hex
		inviteCodePrefix + strings.Repeat("ab", 32),          // wrong length
	} {
		if _, _, err := parseInviteCode(bad); err == nil {
			t.Errorf("parseInviteCode(%q) accepted", bad)
		}
	}
}

// accept links the node to the code's account through the running node, keeps
// the words only for the owner, and waits for the membership to show.
func TestAcceptLinksAndWaits(t *testing.T) {
	entropy, _ := bip39.NewEntropy(128)
	want := accountFromEntropy(entropy)
	var linked string
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/account/link":
			var b struct{ Owner string }
			json.NewDecoder(r.Body).Decode(&b)
			linked = b.Owner
		case "/members/me":
			polls++
			json.NewEncoder(w).Encode(map[string]any{"member": polls > 1, "invited_by": "0xf3f527b70af6012f328d3ede7fcd3f5f3ca6cba2"})
		}
	}))
	defer srv.Close()
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, "account.words"), []byte("older words\n"), 0o600)
	acceptCmd([]string{inviteCodePrefix + hex.EncodeToString(entropy), "--data", data, "--gateway", strings.TrimPrefix(srv.URL, "http://"), "--wait", "10s"}, t.TempDir())
	if linked != want {
		t.Fatalf("linked %q, want %q", linked, want)
	}
	if polls < 2 {
		t.Fatalf("polled /members/me %d times", polls)
	}
	fi, err := os.Stat(filepath.Join(data, "account.words"))
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) { // Windows has no mode bits
		t.Fatalf("account.words: %v %v", fi, err)
	}
	words, _ := os.ReadFile(filepath.Join(data, "account.words"))
	if key, err := account.KeyFromMnemonic(strings.TrimSpace(string(words))); err != nil || account.EthAddress(key.PubKey()) != want {
		t.Fatalf("saved words do not give %s: %v", want, err)
	}
	if prev, _ := filepath.Glob(filepath.Join(data, "account.words.prev-*")); len(prev) != 1 {
		t.Fatalf("older words not kept: %v", prev)
	}
}
