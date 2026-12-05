package privilege

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestChoosePortAcceptsOneOrTwoPorts(t *testing.T) {
	for _, input := range []struct{ value, want string }{
		{"8080", "8080"},
		{" 8090 , 8443 ", "8090,8443"},
	} {
		got, err := ChoosePort(input.value, "", "", false)
		if err != nil || got != input.want {
			t.Errorf("ChoosePort(%q) = %q, %v; want %q", input.value, got, err, input.want)
		}
	}
	for _, input := range []string{"8080,", ",8443", "80,443,8080", "80,80", "0,443", "8080,65536"} {
		if _, err := ChoosePort(input, "", "", false); err == nil {
			t.Errorf("ChoosePort(%q) accepted invalid ports", input)
		}
	}
}

func TestBindConfiguredPortsClosesPartialListenersOnFailure(t *testing.T) {
	firstProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	firstPort := firstProbe.Addr().(*net.TCPAddr).Port
	if err := firstProbe.Close(); err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := occupied.Close(); err != nil {
			t.Errorf("close occupied test listener: %v", err)
		}
	})
	occupiedPort := occupied.Addr().(*net.TCPAddr).Port

	listeners, err := BindConfiguredPorts("127.0.0.1", fmt.Sprintf("%d,%d", firstPort, occupiedPort))
	if err == nil || listeners != nil {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		t.Fatalf("BindConfiguredPorts() = %v, %v; want failed bind and no returned listeners", listeners, err)
	}
	if !strings.Contains(err.Error(), strconv.Itoa(occupiedPort)) {
		t.Fatalf("bind error %q does not identify the failed port", err)
	}
	rebound, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(firstPort)))
	if err != nil {
		t.Fatalf("first listener remained open after partial failure: %v", err)
	}
	_ = rebound.Close()
}

func TestBindConfiguredPortsReturnsEachListener(t *testing.T) {
	firstProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	firstPort := firstProbe.Addr().(*net.TCPAddr).Port
	_ = firstProbe.Close()
	secondProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	secondPort := secondProbe.Addr().(*net.TCPAddr).Port
	_ = secondProbe.Close()
	if firstPort == secondPort {
		t.Skip("the OS selected the same recently released test port twice")
	}
	listeners, err := BindConfiguredPorts("127.0.0.1", fmt.Sprintf("%d,%d", firstPort, secondPort))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if len(listeners) != 2 {
		t.Fatalf("bound listener count = %d, want 2", len(listeners))
	}
}
