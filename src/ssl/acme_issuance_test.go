package ssl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/miekg/dns"
)

type fakeACMEJWS struct {
	Payload string `json:"payload"`
}

type fakeACMEServer struct {
	t               *testing.T
	server          *httptest.Server
	issuer          *ACMEIssuer
	challengeType   string
	challengePassed bool
	challengeFailed bool
	finalized       bool
	dnsChallenge    func() bool
	mu              sync.Mutex
	nonce           atomic.Uint64
	caKey           *ecdsa.PrivateKey
	caCert          *x509.Certificate
	caPEM           []byte
	certificatePEM  []byte
}

func newFakeACMEServer(t *testing.T, challengeType string) *fakeACMEServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wordList ACME test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fake := &fakeACMEServer{t: t, challengeType: challengeType, caKey: key, caCert: certificate, caPEM: caPEM}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.serveHTTP))
	t.Cleanup(fake.server.Close)
	return fake
}

func (fake *fakeACMEServer) directoryURL() string { return fake.server.URL + "/directory" }

func (fake *fakeACMEServer) httpClient() *http.Client {
	client := fake.server.Client()
	client.Timeout = 10 * time.Second
	return client
}

func (fake *fakeACMEServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", fake.nonce.Add(1)))
	if r.URL.Path == "/directory" && r.Method == http.MethodGet {
		fake.writeJSON(w, map[string]any{
			"newNonce":   fake.server.URL + "/nonce",
			"newAccount": fake.server.URL + "/account",
			"newOrder":   fake.server.URL + "/order",
			"revokeCert": fake.server.URL + "/revoke",
			"keyChange":  fake.server.URL + "/key-change",
			"meta":       map[string]any{"termsOfService": fake.server.URL + "/terms"},
		})
		return
	}
	if r.URL.Path == "/nonce" && (r.Method == http.MethodHead || r.Method == http.MethodGet) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	var envelope fakeACMEJWS
	if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
		http.Error(w, "invalid JWS", http.StatusBadRequest)
		return
	}
	var payload map[string]json.RawMessage
	if envelope.Payload != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
		if err != nil || json.Unmarshal(decoded, &payload) != nil {
			http.Error(w, "invalid payload", http.StatusBadRequest)
			return
		}
	}
	switch r.URL.Path {
	case "/account":
		w.Header().Set("Location", fake.server.URL+"/account/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fake.writeJSON(w, map[string]any{"status": "valid", "contact": []string{}})
	case "/account/1":
		fake.writeJSON(w, map[string]any{"status": "valid", "contact": []string{}})
	case "/order":
		w.Header().Set("Location", fake.server.URL+"/order/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fake.writeOrder(w, "pending")
	case "/order/1":
		fake.mu.Lock()
		finalized, passed := fake.finalized, fake.challengePassed
		fake.mu.Unlock()
		status := "pending"
		if passed {
			status = "ready"
		}
		if finalized {
			status = "valid"
		}
		fake.writeOrder(w, status)
	case "/authz/1":
		fake.mu.Lock()
		passed, failed := fake.challengePassed, fake.challengeFailed
		fake.mu.Unlock()
		status := "pending"
		if passed {
			status = "valid"
		}
		if failed {
			status = "invalid"
		}
		fake.writeJSON(w, map[string]any{
			"identifier": map[string]string{"type": "dns", "value": "example.com"},
			"status":     status,
			"expires":    time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			"challenges": []map[string]any{{
				"type":   fake.challengeType,
				"url":    fake.server.URL + "/challenge/1",
				"status": status,
				"token":  "test-token",
			}},
		})
	case "/challenge/1":
		if envelope.Payload != "" {
			if !fake.validateChallenge(payload) {
				fake.mu.Lock()
				fake.challengeFailed = true
				fake.mu.Unlock()
			} else {
				fake.mu.Lock()
				fake.challengePassed = true
				fake.mu.Unlock()
			}
		}
		fake.mu.Lock()
		passed, failed := fake.challengePassed, fake.challengeFailed
		fake.mu.Unlock()
		status := "processing"
		if passed {
			status = "valid"
		}
		if failed {
			status = "invalid"
		}
		w.Header().Add("Link", "<"+fake.server.URL+"/authz/1>;rel=\"up\"")
		fake.writeJSON(w, map[string]any{"type": fake.challengeType, "url": fake.server.URL + "/challenge/1", "status": status, "token": "test-token"})
	case "/order/1/finalize":
		if !fake.issueCertificate(payload["csr"], w) {
			return
		}
		fake.mu.Lock()
		fake.finalized = true
		fake.mu.Unlock()
		fake.writeOrder(w, "valid")
	case "/certificate/1":
		fake.writeCertificate(w)
	default:
		http.NotFound(w, r)
	}
}

func (fake *fakeACMEServer) validateChallenge(payload map[string]json.RawMessage) bool {
	if fake.issuer == nil {
		return false
	}
	switch fake.challengeType {
	case "http-01":
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/test-token", nil)
		fake.issuer.HTTPHandler(http.NotFoundHandler()).ServeHTTP(recorder, req)
		return recorder.Code == http.StatusOK && strings.Contains(recorder.Body.String(), "test-token.")
	case "tls-alpn-01":
		config := fake.issuer.TLSConfig(&tls.Config{MinVersion: tls.VersionTLS12})
		challengeConfig, err := config.GetConfigForClient(&tls.ClientHelloInfo{
			ServerName: "example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol},
		})
		if err != nil || challengeConfig == nil || len(challengeConfig.NextProtos) != 1 || challengeConfig.NextProtos[0] != tlsalpn01.ACMETLS1Protocol {
			return false
		}
		certificate, err := challengeConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}})
		if err != nil || certificate == nil || len(certificate.Certificate) == 0 {
			return false
		}
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil || leaf.VerifyHostname("example.com") != nil {
			return false
		}
		for _, extension := range leaf.Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}) {
				var digest []byte
				_, err := asn1.Unmarshal(extension.Value, &digest)
				return err == nil && len(digest) == sha256.Size
			}
		}
		return false
	case "dns-01":
		fake.mu.Lock()
		dnsChallenge := fake.dnsChallenge
		fake.mu.Unlock()
		return dnsChallenge != nil && dnsChallenge()
	default:
		return false
	}
}

func (fake *fakeACMEServer) writeOrder(w http.ResponseWriter, status string) {
	fake.writeJSON(w, map[string]any{
		"status":         status,
		"expires":        time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"identifiers":    []map[string]string{{"type": "dns", "value": "example.com"}},
		"authorizations": []string{fake.server.URL + "/authz/1"},
		"finalize":       fake.server.URL + "/order/1/finalize",
		"certificate":    fake.server.URL + "/certificate/1",
	})
}

func (fake *fakeACMEServer) issueCertificate(encodedCSR json.RawMessage, w http.ResponseWriter) bool {
	var csrValue string
	if err := json.Unmarshal(encodedCSR, &csrValue); err != nil {
		http.Error(w, "missing CSR", http.StatusBadRequest)
		return false
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(csrValue)
	if err != nil {
		http.Error(w, "invalid CSR", http.StatusBadRequest)
		return false
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		http.Error(w, "invalid CSR", http.StatusBadRequest)
		return false
	}
	if err := csr.CheckSignature(); err != nil {
		http.Error(w, "invalid CSR signature", http.StatusBadRequest)
		return false
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		http.Error(w, "serial generation failed", http.StatusInternalServerError)
		return false
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               csr.Subject,
		DNSNames:              append([]string(nil), csr.DNSNames...),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, fake.caCert, csr.PublicKey, fake.caKey)
	if err != nil {
		http.Error(w, "certificate generation failed", http.StatusInternalServerError)
		return false
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), fake.caPEM...)
	fake.mu.Lock()
	fake.certificatePEM = chain
	fake.mu.Unlock()
	return true
}

func (fake *fakeACMEServer) writeCertificate(w http.ResponseWriter) {
	fake.mu.Lock()
	certificate := append([]byte(nil), fake.certificatePEM...)
	fake.mu.Unlock()
	if len(certificate) == 0 {
		http.Error(w, "certificate unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(certificate)
}

func (fake *fakeACMEServer) writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		fake.t.Errorf("encode fake ACME response: %v", err)
	}
}

func TestACMEIssuanceThroughHTTPAndTLSALPNListeners(t *testing.T) {
	for _, challengeType := range []string{"http-01", "tls-alpn-01"} {
		t.Run(challengeType, func(t *testing.T) {
			fake := newFakeACMEServer(t, challengeType)
			issuer, err := NewACMEIssuer(ACMEConfig{
				ConfigDir: t.TempDir(), Email: "admin@example.com", Challenge: challengeType,
				caDirectoryURL: fake.directoryURL(),
				httpClient:     fake.httpClient(),
			})
			if err != nil {
				t.Fatal(err)
			}
			fake.issuer = issuer
			material, err := issuer.Issue(context.Background(), "example.com")
			if err != nil {
				t.Fatalf("ACME issuance failed: %v", err)
			}
			if err := validateMaterial(material, "example.com", time.Now().UTC()); err != nil {
				t.Fatalf("issued certificate material failed validation: %v", err)
			}
			if _, err := tls.X509KeyPair(material.FullChain, material.PrivateKey); err != nil {
				t.Fatalf("issued certificate and key do not match: %v", err)
			}
			if _, ok := issuer.shared.httpToken("test-token"); ok {
				t.Fatal("HTTP challenge token remained installed after issuance")
			}
			if _, ok := issuer.shared.tlsCertificate("example.com"); ok {
				t.Fatal("TLS-ALPN challenge certificate remained installed after issuance")
			}
		})
	}
}

func TestACMEIssuanceFailureAndChallengeReload(t *testing.T) {
	fake := newFakeACMEServer(t, "http-01")
	issuer, err := NewACMEIssuer(ACMEConfig{
		ConfigDir: t.TempDir(), Email: "admin@example.com", Challenge: "http-01",
		caDirectoryURL: fake.directoryURL(),
		httpClient:     fake.httpClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	fake.issuer = issuer
	fake.challengeFailed = true
	if _, err := issuer.Issue(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "ACME certificate request failed") {
		t.Fatalf("failed challenge returned error %v", err)
	}
	if _, ok := issuer.shared.httpToken("test-token"); ok {
		t.Fatal("failed HTTP challenge token remained installed")
	}
	fake.mu.Lock()
	fake.challengeFailed = false
	fake.challengePassed = false
	fake.finalized = false
	fake.challengeType = "http-01"
	fake.mu.Unlock()

	if err := issuer.Reconfigure(ACMEConfig{
		ConfigDir: issuer.config.ConfigDir, Email: "admin@example.com", Challenge: "tls-alpn-01",
		caDirectoryURL: fake.directoryURL(),
		httpClient:     fake.httpClient(),
	}); err != nil {
		t.Fatalf("reload ACME challenge configuration: %v", err)
	}
	fake.mu.Lock()
	fake.challengeType = "tls-alpn-01"
	fake.mu.Unlock()
	material, err := issuer.Issue(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("issuance after challenge configuration reload failed: %v", err)
	}
	if err := validateMaterial(material, "example.com", time.Now().UTC()); err != nil {
		t.Fatalf("reloaded challenge certificate failed validation: %v", err)
	}
	if issuer.config.Challenge != "tls-alpn-01" {
		t.Fatalf("reloaded challenge = %q", issuer.config.Challenge)
	}
	if err := issuer.Reconfigure(ACMEConfig{ConfigDir: issuer.config.ConfigDir, Challenge: "dns-01"}); err == nil {
		t.Fatal("invalid DNS-01 reload was accepted without a provider")
	}
	if issuer.config.Challenge != "tls-alpn-01" {
		t.Fatalf("failed reload replaced the active challenge with %q", issuer.config.Challenge)
	}
}

func TestACMEDNSIssuanceAndCredentialReload(t *testing.T) {
	dnsAddress, records := newACMEDNSAuthority(t)
	fake := newFakeACMEServer(t, "dns-01")
	fake.dnsChallenge = records.hasChallengeTXT
	issuer, err := newACMEDNSIssuer(t, fake, dnsAddress, "35")
	if err != nil {
		t.Fatal(err)
	}
	fake.issuer = issuer

	if _, err := issuer.Issue(context.Background(), "example.com"); err != nil {
		t.Fatalf("DNS-01 issuance failed: %v", err)
	}
	requests := records.snapshot()
	if len(requests) != 2 {
		t.Fatalf("DNS update request count after issuance = %d, want insert and cleanup", len(requests))
	}
	challengeValue := challengeFromUpdate(requests[0])
	assertDynamicUpdate(t, requests[0], "_acme-challenge.example.com.", challengeValue, dns.ClassINET, true)
	assertDynamicUpdate(t, requests[1], "_acme-challenge.example.com.", challengeValue, dns.ClassNONE, false)
	if records.hasTXT(challengeValue) {
		t.Fatal("DNS-01 challenge TXT record remained after issuance")
	}

	updatedCredentials := acmeDNSCredentials(dnsAddress, "59")
	if err := issuer.Reconfigure(ACMEConfig{
		ConfigDir: issuer.config.ConfigDir, Email: "admin@example.com", Challenge: "dns-01",
		DNSProvider: "rfc2136", DNSCredentials: updatedCredentials,
		caDirectoryURL: fake.directoryURL(), httpClient: fake.httpClient(),
		dns01Options: []dns01.ChallengeOption{dns01.PropagationWait(0, true)},
	}); err != nil {
		t.Fatalf("reload DNS-01 credentials: %v", err)
	}
	fake.mu.Lock()
	fake.challengePassed = false
	fake.challengeFailed = false
	fake.finalized = false
	fake.challengeType = "dns-01"
	fake.mu.Unlock()
	if _, err := issuer.Issue(context.Background(), "example.com"); err != nil {
		t.Fatalf("DNS-01 issuance after credential reload failed: %v", err)
	}
	requests = records.snapshot()
	if len(requests) != 4 {
		t.Fatalf("DNS update request count after credential reload = %d, want 4", len(requests))
	}
	secondChallenge := challengeFromUpdate(requests[2])
	secondTXT, ok := requests[2].Ns[1].(*dns.TXT)
	if !ok || secondTXT.Hdr.Ttl != 59 {
		t.Fatalf("reloaded DNS update TTL = %#v, want 59", requests[2].Ns)
	}
	assertDynamicUpdate(t, requests[2], "_acme-challenge.example.com.", secondChallenge, dns.ClassINET, true)
	assertDynamicUpdate(t, requests[3], "_acme-challenge.example.com.", secondChallenge, dns.ClassNONE, false)
}

func TestACMEDNSIssuanceFailureCleansChallenge(t *testing.T) {
	dnsAddress, records := newACMEDNSAuthority(t)
	fake := newFakeACMEServer(t, "dns-01")
	fake.dnsChallenge = func() bool { return false }
	issuer, err := newACMEDNSIssuer(t, fake, dnsAddress, "35")
	if err != nil {
		t.Fatal(err)
	}
	fake.issuer = issuer

	if _, err := issuer.Issue(context.Background(), "example.com"); err == nil || !strings.Contains(err.Error(), "ACME certificate request failed") {
		t.Fatalf("failed DNS-01 challenge returned error %v", err)
	}
	requests := records.snapshot()
	if len(requests) != 2 {
		t.Fatalf("DNS update request count after failed issuance = %d, want insert and cleanup", len(requests))
	}
	value := challengeFromUpdate(requests[0])
	assertDynamicUpdate(t, requests[0], "_acme-challenge.example.com.", value, dns.ClassINET, true)
	assertDynamicUpdate(t, requests[1], "_acme-challenge.example.com.", value, dns.ClassNONE, false)
	if records.hasTXT(value) {
		t.Fatal("DNS-01 challenge TXT record remained after failed issuance")
	}
}

func newACMEDNSIssuer(t *testing.T, fake *fakeACMEServer, serverAddress, ttl string) (*ACMEIssuer, error) {
	t.Helper()
	return NewACMEIssuer(ACMEConfig{
		ConfigDir: t.TempDir(), Email: "admin@example.com", Challenge: "dns-01",
		DNSProvider: "rfc2136", DNSCredentials: acmeDNSCredentials(serverAddress, ttl),
		caDirectoryURL: fake.directoryURL(), httpClient: fake.httpClient(),
		dns01Options: []dns01.ChallengeOption{dns01.PropagationWait(0, true)},
	})
}

func acmeDNSCredentials(serverAddress, ttl string) map[string]string {
	credentials := rfc2136Credentials("DNSUPDATE_", serverAddress, rfc2136Secret)
	credentials["DNSUPDATE_TTL"] = ttl
	credentials["DNSUPDATE_PROPAGATION_TIMEOUT"] = "2"
	credentials["DNSUPDATE_POLLING_INTERVAL"] = "1"
	credentials["DNSUPDATE_SEQUENCE_INTERVAL"] = "1"
	return credentials
}

type acmeDNSRecords struct {
	mu      sync.Mutex
	records map[string]map[string]struct{}
	updates []*dns.Msg
}

func newACMEDNSAuthority(t *testing.T) (string, *acmeDNSRecords) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("listen for ACME DNS queries on port 53: %v", err)
	}
	store := &acmeDNSRecords{records: make(map[string]map[string]struct{})}
	server := &dns.Server{
		PacketConn: packetConn,
		TsigSecret: map[string]string{rfc2136KeyName: rfc2136Secret},
		MsgAcceptFunc: func(header dns.Header) dns.MsgAcceptAction {
			opcode := int(header.Bits>>11) & 0xF
			if opcode == dns.OpcodeUpdate && header.Bits&0x8000 == 0 {
				return dns.MsgAccept
			}
			return dns.DefaultMsgAcceptFunc(header)
		},
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			if request.Opcode == dns.OpcodeUpdate {
				store.applyUpdate(request)
				store.mu.Lock()
				store.updates = append(store.updates, request.Copy())
				store.mu.Unlock()
				if tsig := request.IsTsig(); tsig != nil {
					response.SetTsig(tsig.Hdr.Name, tsig.Algorithm, tsig.Fudge, time.Now().Unix())
				}
			} else {
				store.answer(response, request)
			}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	previousClient := dns01.DefaultClient()
	dns01.SetDefaultClient(dns01.NewClient(&dns01.Options{
		RecursiveNameservers: []string{packetConn.LocalAddr().String()},
		NetworkStack:         challenge.IPv4Only,
	}))
	t.Cleanup(func() { dns01.SetDefaultClient(previousClient) })
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	return packetConn.LocalAddr().String(), store
}

func (records *acmeDNSRecords) applyUpdate(request *dns.Msg) {
	records.mu.Lock()
	defer records.mu.Unlock()
	for _, record := range request.Ns {
		txt, ok := record.(*dns.TXT)
		if !ok {
			continue
		}
		name := strings.ToLower(txt.Hdr.Name)
		switch txt.Hdr.Class {
		case dns.ClassINET:
			if records.records[name] == nil {
				records.records[name] = make(map[string]struct{})
			}
			records.records[name][strings.Join(txt.Txt, "")] = struct{}{}
		case dns.ClassANY:
			delete(records.records, name)
		case dns.ClassNONE:
			delete(records.records[name], strings.Join(txt.Txt, ""))
		}
	}
}

func (records *acmeDNSRecords) answer(response, request *dns.Msg) {
	response.Authoritative = true
	for _, question := range request.Question {
		switch question.Qtype {
		case dns.TypeSOA:
			if question.Name == "example.com." || strings.HasSuffix(question.Name, ".example.com.") {
				response.Answer = append(response.Answer, &dns.SOA{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
					Ns:  "localhost.", Mbox: "hostmaster.example.com.", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60,
				})
			}
		case dns.TypeNS:
			if question.Name == "example.com." {
				response.Answer = append(response.Answer, &dns.NS{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "localhost.",
				})
			}
		case dns.TypeTXT:
			records.mu.Lock()
			for value := range records.records[strings.ToLower(question.Name)] {
				response.Answer = append(response.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{value},
				})
			}
			records.mu.Unlock()
		}
	}
}

func (records *acmeDNSRecords) snapshot() []*dns.Msg {
	records.mu.Lock()
	defer records.mu.Unlock()
	updates := make([]*dns.Msg, len(records.updates))
	for index, update := range records.updates {
		updates[index] = update.Copy()
	}
	return updates
}

func (records *acmeDNSRecords) hasTXT(value string) bool {
	records.mu.Lock()
	defer records.mu.Unlock()
	for _, values := range records.records {
		if _, ok := values[value]; ok {
			return true
		}
	}
	return false
}

func (records *acmeDNSRecords) hasChallengeTXT() bool {
	records.mu.Lock()
	defer records.mu.Unlock()
	return len(records.records["_acme-challenge.example.com."]) > 0
}

func challengeFromUpdate(request *dns.Msg) string {
	for _, record := range request.Ns {
		if txt, ok := record.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET {
			return strings.Join(txt.Txt, "")
		}
	}
	return ""
}
