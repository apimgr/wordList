package ssl

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	legoDNS "github.com/go-acme/lego/v5/providers/dns"
	"github.com/miekg/dns"
)

const (
	rfc2136KeyName   = "acme.example.com."
	rfc2136Secret    = "dGVzdC1yZmMyMTM2LXNlY3JldA=="
	rfc2136BadSecret = "d3JvbmctcmZjMjEzNi1zZWNyZXQ="
)

type dnsUpdateCapture struct {
	mu       sync.Mutex
	requests []*dns.Msg
}

func newDNSUpdateServer(t *testing.T, address, secret string) (string, *dnsUpdateCapture) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("listen for DNS updates on %s: %v", address, err)
	}
	capture := &dnsUpdateCapture{}
	server := &dns.Server{
		PacketConn: packetConn,
		TsigSecret: map[string]string{rfc2136KeyName: secret},
		MsgAcceptFunc: func(header dns.Header) dns.MsgAcceptAction {
			opcode := int(header.Bits>>11) & 0xF
			if opcode == dns.OpcodeUpdate && header.Bits&0x8000 == 0 {
				return dns.MsgAccept
			}
			return dns.DefaultMsgAcceptFunc(header)
		},
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			capture.mu.Lock()
			capture.requests = append(capture.requests, request.Copy())
			capture.mu.Unlock()
			response := new(dns.Msg)
			response.SetReply(request)
			if tsig := request.IsTsig(); tsig != nil {
				if writer.TsigStatus() != nil {
					response.Rcode = dns.RcodeNotAuth
				}
				response.SetTsig(tsig.Hdr.Name, tsig.Algorithm, tsig.Fudge, time.Now().Unix())
				if writer.TsigStatus() != nil {
					response.IsTsig().Error = dns.RcodeBadSig
				}
			}
			_ = writer.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return packetConn.LocalAddr().String(), capture
}

func (capture *dnsUpdateCapture) snapshot() []*dns.Msg {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	requests := make([]*dns.Msg, len(capture.requests))
	for index, request := range capture.requests {
		requests[index] = request.Copy()
	}
	return requests
}

func TestRFC2136SignedInsertAndExactRemoval(t *testing.T) {
	serverAddress, capture := newDNSUpdateServer(t, "127.0.0.1:0", rfc2136Secret)
	credentials := rfc2136Credentials("DNSUPDATE_", serverAddress, rfc2136Secret)
	issuer := newRFC2136Issuer(t, "rfc2136", credentials)
	provider := newRFC2136Provider(t, issuer, "rfc2136")

	const domain = "example.com"
	const keyAuth = "token.thumbprint"
	if err := provider.Present(context.Background(), domain, "token", keyAuth); err != nil {
		t.Fatalf("Present() error = %v", err)
	}
	if err := provider.CleanUp(context.Background(), domain, "token", keyAuth); err != nil {
		t.Fatalf("CleanUp() error = %v", err)
	}

	requests := capture.snapshot()
	if len(requests) != 2 {
		t.Fatalf("dynamic update request count = %d, want 2", len(requests))
	}
	challengeName := "_acme-challenge.example.com."
	challengeValue := rfc2136ChallengeValue(t, domain, keyAuth)
	assertDynamicUpdate(t, requests[0], challengeName, challengeValue, dns.ClassINET, true)
	assertDynamicUpdate(t, requests[1], challengeName, challengeValue, dns.ClassNONE, false)
	for _, request := range requests {
		if request.IsTsig() == nil {
			t.Fatal("signed update did not include TSIG")
		}
	}
}

func TestRFC2136LegacyCredentialNamesAndProviderAlias(t *testing.T) {
	serverAddress, capture := newDNSUpdateServer(t, "127.0.0.1:0", rfc2136Secret)
	credentials := rfc2136Credentials("RFC2136_", serverAddress, rfc2136Secret)
	issuer := newRFC2136Issuer(t, "dnsupdate", credentials)
	provider := newRFC2136Provider(t, issuer, "dnsupdate")
	if err := provider.Present(context.Background(), "example.com", "token", "token.thumbprint"); err != nil {
		t.Fatalf("Present() with RFC2136_* credentials and dnsupdate alias: %v", err)
	}
	requests := capture.snapshot()
	if len(requests) != 1 || requests[0].IsTsig() == nil {
		t.Fatalf("legacy-credential update requests = %#v", requests)
	}
	assertDynamicUpdate(t, requests[0], "_acme-challenge.example.com.", rfc2136ChallengeValue(t, "example.com", "token.thumbprint"), dns.ClassINET, true)
}

func TestRFC2136UnsignedUpdateAndDefaultPort(t *testing.T) {
	serverAddress, capture := newDNSUpdateServer(t, "127.0.0.1:53", "")
	if serverAddress != "127.0.0.1:53" {
		t.Fatalf("DNS server address = %q, want default port 53", serverAddress)
	}
	credentials := map[string]string{
		"DNSUPDATE_NAMESERVER":  "127.0.0.1",
		"DNSUPDATE_ZONES":       "example.com.",
		"DNSUPDATE_DNS_TIMEOUT": "1",
	}
	issuer := newRFC2136Issuer(t, "rfc2136", credentials)
	provider := newRFC2136Provider(t, issuer, "rfc2136")
	if err := provider.Present(context.Background(), "example.com", "token", "token.thumbprint"); err != nil {
		t.Fatalf("unsigned Present() with a port-less nameserver: %v", err)
	}
	requests := capture.snapshot()
	if len(requests) != 1 || requests[0].IsTsig() != nil {
		t.Fatalf("unsigned update requests = %#v", requests)
	}
	assertDynamicUpdate(t, requests[0], "_acme-challenge.example.com.", rfc2136ChallengeValue(t, "example.com", "token.thumbprint"), dns.ClassINET, true)
}

func TestRFC2136BadSignatureDoesNotRevealSecret(t *testing.T) {
	serverAddress, _ := newDNSUpdateServer(t, "127.0.0.1:0", rfc2136Secret)
	wrongSecret := rfc2136BadSecret
	credentials := rfc2136Credentials("DNSUPDATE_", serverAddress, wrongSecret)
	issuer := newRFC2136Issuer(t, "rfc2136", credentials)
	provider := newRFC2136Provider(t, issuer, "rfc2136")
	err := provider.Present(context.Background(), "example.com", "token", "token.thumbprint")
	if err == nil {
		t.Fatal("Present() with a wrong TSIG secret succeeded")
	}
	safeError := safeACMERequestError(err)
	if !strings.Contains(safeError.Error(), "BADSIG") {
		t.Fatalf("wrong-key error = %v, want a BADSIG classification", safeError)
	}
	if strings.Contains(err.Error(), wrongSecret) || strings.Contains(safeError.Error(), wrongSecret) {
		t.Fatal("wrong-key error exposed the TSIG secret")
	}
}

func newRFC2136Issuer(t *testing.T, provider string, credentials map[string]string) *ACMEIssuer {
	t.Helper()
	issuer, err := NewACMEIssuer(ACMEConfig{
		ConfigDir:      t.TempDir(),
		Challenge:      "dns-01",
		DNSProvider:    provider,
		DNSCredentials: credentials,
	})
	if err != nil {
		t.Fatalf("NewACMEIssuer(%s) error = %v", provider, err)
	}
	return issuer
}

func newRFC2136Provider(t *testing.T, issuer *ACMEIssuer, providerName string) challenge.Provider {
	t.Helper()
	provider, err := issuer.withDNSCredentials(func() (challenge.Provider, error) {
		return legoDNS.NewDNSChallengeProviderByName(providerName)
	})
	if err != nil {
		t.Fatalf("new DNS provider %q: %v", providerName, err)
	}
	return provider
}

func rfc2136Credentials(prefix, serverAddress, secret string) map[string]string {
	return map[string]string{
		prefix + "NAMESERVER":     serverAddress,
		prefix + "ZONES":          "example.com.",
		prefix + "TSIG_KEY":       rfc2136KeyName,
		prefix + "TSIG_SECRET":    secret,
		prefix + "TSIG_ALGORITHM": "hmac-sha256.",
		prefix + "DNS_TIMEOUT":    "1",
	}
}

func rfc2136ChallengeValue(t *testing.T, domain, keyAuth string) string {
	t.Helper()
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	return dns01.GetChallengeInfo(context.Background(), domain, keyAuth).Value
}

func assertDynamicUpdate(t *testing.T, request *dns.Msg, name, value string, class uint16, includeRRSetRemoval bool) {
	t.Helper()
	if request.Opcode != dns.OpcodeUpdate || len(request.Question) != 1 || request.Question[0].Name != "example.com." {
		t.Fatalf("dynamic update zone/question = %#v", request.Question)
	}
	wantRecords := 1
	if includeRRSetRemoval {
		wantRecords = 2
	}
	if len(request.Ns) != wantRecords {
		t.Fatalf("dynamic update records = %#v, want %d", request.Ns, wantRecords)
	}
	foundExactRecord := false
	for _, record := range request.Ns {
		txt, ok := record.(*dns.TXT)
		if !ok || txt.Hdr.Name != name || txt.Hdr.Rrtype != dns.TypeTXT {
			t.Fatalf("dynamic update contains unexpected record %#v", record)
		}
		if txt.Hdr.Class == dns.ClassANY {
			if !includeRRSetRemoval || txt.Hdr.Ttl != 0 || len(txt.Txt) != 0 {
				t.Fatalf("unexpected TXT RRset removal %#v", txt)
			}
			continue
		}
		if txt.Hdr.Class != class || len(txt.Txt) != 1 || txt.Txt[0] != value {
			t.Fatalf("dynamic update TXT record = %#v", txt)
		}
		if class == dns.ClassINET && txt.Hdr.Ttl == 0 || class != dns.ClassINET && txt.Hdr.Ttl != 0 {
			t.Fatalf("dynamic update TXT TTL = %d for class %d", txt.Hdr.Ttl, txt.Hdr.Class)
		}
		foundExactRecord = true
	}
	if !foundExactRecord {
		t.Fatalf("dynamic update did not carry the exact challenge value %q", value)
	}
}

func TestRFC2136CredentialErrorMentionsFieldOnly(t *testing.T) {
	const secret = "unique-secret-never-log"
	err := fmt.Errorf("DNSUPDATE_TSIG_SECRET: %s", secret)
	safe := safeProviderError(err, map[string]string{"DNSUPDATE_TSIG_SECRET": secret})
	if safe != "DNSUPDATE_TSIG_SECRET" || strings.Contains(safe, secret) {
		t.Fatalf("safeProviderError() = %q", safe)
	}
}
