package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	openpgp "github.com/apimgr/wordList/src/pgp"
	"github.com/go-chi/chi/v5"
)

func TestWebKeyDirectoryRoutes(t *testing.T) {
	configDir := t.TempDir()
	files, err := openpgp.NewFiles(configDir, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := openpgp.GenerateKeyPair("Security <security@wordlist.apimgr.us>", testKeyExpiry())
	if err != nil {
		t.Fatal(err)
	}
	if err := files.SavePair(pair); err != nil {
		t.Fatal(err)
	}
	SetPGPFiles(files)
	t.Cleanup(func() { SetPGPFiles(nil) })
	cfg := &config.ServerConfig{}
	cfg.Server.Contact.Security.Email = "Security Team <Security@WordList.APIMgr.US>"
	router := chi.NewRouter()
	router.Get("/.well-known/openpgpkey/hu/{hash}", webKeyDirectoryHandler(cfg, false))
	router.Get("/.well-known/openpgpkey/policy", webKeyDirectoryHandler(cfg, true))

	hash := wkdHash("security")
	if len(hash) != 32 || strings.Trim(hash, zbase32Alphabet) != "" {
		t.Fatalf("WKD z-base-32 hash = %q", hash)
	}
	request := httptest.NewRequest(http.MethodGet, "http://wordlist.apimgr.us/.well-known/openpgpkey/hu/"+hash, nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(response.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("WKD key response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	for _, host := range []string{"other.wordlist.apimgr.us", "api.wordlist.apimgr.us:8443"} {
		request = httptest.NewRequest(http.MethodGet, "http://"+host+"/.well-known/openpgpkey/hu/"+hash, nil)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("WKD answered for unserved contact host %q with %d", host, response.Code)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "http://wordlist.apimgr.us/.well-known/openpgpkey/hu/"+strings.Repeat("a", 32), nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("WKD answered for an unknown mailbox hash: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "http://wordlist.apimgr.us/.well-known/openpgpkey/policy", nil)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("WKD policy response = %d %q", response.Code, response.Body.String())
	}
}

func testKeyExpiry() time.Time { return time.Now().UTC().AddDate(2, 0, 0) }
