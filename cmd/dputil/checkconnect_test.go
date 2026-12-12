package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassifyIP(t *testing.T) {
	cases := []struct {
		ip   string
		want ipKind
	}{
		{"8.8.8.8", ipPublic},
		{"203.0.113.7", ipPublic},
		{"2001:4860:4860::8888", ipPublic},
		{"10.1.2.3", ipPrivate},
		{"172.16.0.1", ipPrivate},
		{"172.31.255.255", ipPrivate},
		{"172.32.0.1", ipPublic},
		{"192.168.1.1", ipPrivate},
		{"fd00::1", ipPrivate},
		{"100.64.0.1", ipCGNAT},
		{"100.127.255.255", ipCGNAT},
		{"100.128.0.1", ipPublic},
		{"127.0.0.1", ipLocalOnly},
		{"0.0.0.0", ipLocalOnly},
		{"169.254.1.1", ipLocalOnly},
		{"::1", ipLocalOnly},
	}
	for _, c := range cases {
		if got := classifyIP(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("classifyIP(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestParseTraceHop(t *testing.T) {
	cases := []struct {
		line  string
		hop   int
		ip    string
		isHop bool
	}{
		// Windows tracert -d
		{"Tracing route to 192.0.2.1 over a maximum of 20 hops", 0, "", false},
		{"  1    <1 ms    <1 ms    <1 ms  192.168.1.1", 1, "192.168.1.1", true},
		{"  3    12 ms    11 ms    12 ms  203.0.113.1", 3, "203.0.113.1", true},
		{"  4     *        *        *     Request timed out.", 4, "", true},
		{"  5     *       14 ms     *     198.51.100.9", 5, "198.51.100.9", true},
		{"  2  192.168.1.1  reports: Destination host unreachable.", 2, "192.168.1.1", true},
		{"Trace complete.", 0, "", false},
		{"", 0, "", false},
		// Linux / macOS traceroute -n -q 1
		{"traceroute to 192.0.2.1 (192.0.2.1), 20 hops max, 60 byte packets", 0, "", false},
		{" 1  192.168.1.1  0.512 ms", 1, "192.168.1.1", true},
		{" 7  *", 7, "", true},
		{"12  2001:db8::1  20.100 ms", 12, "2001:db8::1", true},
	}
	for _, c := range cases {
		hop, ip, isHop := parseTraceHop(c.line)
		if hop != c.hop || ip != c.ip || isHop != c.isHop {
			t.Errorf("parseTraceHop(%q) = (%d, %q, %v), want (%d, %q, %v)", c.line, hop, ip, isHop, c.hop, c.ip, c.isHop)
		}
	}
}

func TestTempListener(t *testing.T) {
	var remotes []net.Addr
	remoteCh := make(chan net.Addr, 1)
	ln, err := startTempListener(0, func(r net.Addr) { remoteCh <- r }) // any free port
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.ln.Addr().(*net.TCPAddr).Port

	if ln.waitAccepted(100 * time.Millisecond) {
		t.Fatal("reported an accepted connection before any dial")
	}
	if !isLocalPortOpen(port) {
		t.Fatal("isLocalPortOpen = false while the temp listener is open")
	}
	if !ln.waitAccepted(2 * time.Second) {
		t.Fatal("dial to the temp listener was not observed")
	}
	select {
	case r := <-remoteCh:
		remotes = append(remotes, r)
	case <-time.After(2 * time.Second):
		t.Fatal("onAccept was not called")
	}
	if len(remotes) != 1 || !strings.HasPrefix(remotes[0].String(), "127.0.0.1:") {
		t.Fatalf("onAccept got %v, want one 127.0.0.1 address", remotes)
	}

	ln.Close()
	if isLocalPortOpen(port) {
		t.Fatal("port still open after Close")
	}
}

func echoServer(t *testing.T, status int, body string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestExternalIP_NotConfigured(t *testing.T) {
	t.Setenv(ipEchoURLsEnv, " , ")
	if _, err := externalIP(); !errors.Is(err, errNoIPEchoURLs) {
		t.Fatalf("err = %v, want errNoIPEchoURLs", err)
	}
}

func TestExternalIP_MajorityWins(t *testing.T) {
	good1 := echoServer(t, http.StatusOK, "203.0.113.7\n")
	good2 := echoServer(t, http.StatusOK, " 203.0.113.7 ")
	wrong := echoServer(t, http.StatusOK, "198.51.100.1")
	broken := echoServer(t, http.StatusInternalServerError, "")
	garbage := echoServer(t, http.StatusOK, "<html>not an ip</html>")
	t.Setenv(ipEchoURLsEnv, strings.Join([]string{wrong, broken, good1, garbage, good2}, ","))

	ip, err := externalIP()
	if err != nil {
		t.Fatal(err)
	}
	if !ip.Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("ip = %v, want 203.0.113.7", ip)
	}
}

func TestExternalIP_AllFail(t *testing.T) {
	t.Setenv(ipEchoURLsEnv, echoServer(t, http.StatusOK, "2001:db8::1")) // IPv6 is rejected
	if _, err := externalIP(); err == nil {
		t.Fatal("expected an error when no service returns an IPv4 address")
	}
}

func TestClassifyDialError_Refused(t *testing.T) {
	// Grab a free local port, then close it so nothing is listening there.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	_, err = net.DialTimeout("tcp", addr, 5*time.Second)
	if err == nil {
		t.Skip("port unexpectedly accepted a connection")
	}
	if got := classifyDialError(err); got != dialRefused {
		t.Fatalf("classifyDialError(%v) = %v, want dialRefused", err, got)
	}
}

func TestClassifyDialError_Timeout(t *testing.T) {
	// 192.0.2.0/24 (TEST-NET-1) is never routed; a 1ns timeout guarantees a timeout error regardless.
	_, err := net.DialTimeout("tcp", "192.0.2.1:30303", time.Nanosecond)
	if err == nil {
		t.Skip("dial unexpectedly succeeded")
	}
	if got := classifyDialError(err); got != dialTimeout {
		t.Fatalf("classifyDialError(%v) = %v, want dialTimeout", err, got)
	}
}
