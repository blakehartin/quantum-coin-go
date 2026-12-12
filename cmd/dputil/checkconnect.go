package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quantumcoinproject/quantum-coin-go/p2p/nat"
)

// checkconnect tells a node runner, in plain language, whether their P2P port can be reached
// from the internet, and if not, roughly where the connection stops.
//
//	dputil checkconnect             find this network's public IP, then test TCP port 30303 on it
//	dputil checkconnect IP_ADDRESS  test IP_ADDRESS (e.g. run from another network for a definitive check)
//	dputil checkconnect -listen     same test, but afterwards keep TCP 30303 open until Ctrl+C,
//	                                printing incoming connections (for a manual test from elsewhere)
//
// The port is always 30303 (TCP). The public IP comes from the IP-echo URLs in DP_IP_ECHO_URLS if
// the node runner configured any (no service is built in), and from the home router over UPnP /
// NAT-PMP (the same mechanism the node uses at startup with the default --nat any); failing both,
// a public address bound directly to this machine (typical of cloud servers) is used.

const (
	defaultP2PPort         = 30303
	checkConnectTimeout    = 15 * time.Second
	localListenTimeout     = 3 * time.Second
	acceptConfirmTimeout   = 2 * time.Second
	routerDiscoveryTimeout = 20 * time.Second
	traceRouteTimeout      = 120 * time.Second
	traceRouteMaxHops      = 20
	// Stop the trace once this many hops in a row give no answer: past that point it almost never
	// recovers, and a simple user should not have to watch a minute of "Request timed out".
	traceRouteSilentHopsToStop = 5
)

// ipKind classifies an address by whether other machines on the internet can dial it.
type ipKind int

const (
	ipPublic ipKind = iota
	ipPrivate
	ipCGNAT
	ipLocalOnly
)

var cgnatBlock = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func classifyIP(ip net.IP) ipKind {
	switch {
	case ip.IsLoopback(), ip.IsUnspecified(), ip.IsLinkLocalUnicast(), ip.IsMulticast():
		return ipLocalOnly
	case cgnatBlock.Contains(ip):
		return ipCGNAT
	case ip.IsPrivate():
		return ipPrivate
	default:
		return ipPublic
	}
}

// dialFailure classifies a failed TCP dial into the few cases a node runner can act on.
type dialFailure int

const (
	dialRefused dialFailure = iota
	dialTimeout
	dialUnreachable
	dialOther
)

func classifyDialError(err error) dialFailure {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return dialTimeout
	}
	// Windows reports WSAECONNREFUSED etc. with its own errno values and wording, so match on the
	// text as well as on the POSIX errno.
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), strings.Contains(msg, "refused"):
		return dialRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), strings.Contains(msg, "unreachable"):
		return dialUnreachable
	default:
		return dialOther
	}
}

const listenFlag = "-listen"

// checkConnect parses "[-listen] [IP_ADDRESS]" (either order), runs the test, and owns the temporary
// listener: it is closed when the test ends, or with -listen kept open until Ctrl+C so the port can
// also be tested manually (e.g. from another network), printing each incoming connection.
func checkConnect() {
	port := defaultP2PPort // fixed: the node's P2P port is always 30303
	var ipArg string
	keepOpen := false
	for _, a := range os.Args[2:] {
		if a == listenFlag || a == "-"+listenFlag {
			keepOpen = true
		} else if ipArg == "" {
			ipArg = a
		}
	}
	autoDetected := ipArg == ""

	if autoDetected {
		if ip := localLANIP(); ip != nil {
			fmt.Println("This machine's local IP:", ip, "(your router's port forward must point to this address)")
			if classifyIP(ip) == ipCGNAT {
				fmt.Println("   WARNING:", ip, "is a carrier-grade NAT / VPN address (100.64.0.0/10). Either your internet")
				fmt.Println("   provider uses carrier-grade NAT, or a VPN (e.g. Tailscale) is carrying this machine's traffic.")
				fmt.Println("   Incoming connections cannot reach the node this way; turn the VPN off for this test, or ask")
				fmt.Println("   your provider for a public IPv4 address.")
			}
			fmt.Println("")
		}
	}

	// Incoming connections are only printed once the test is over and the port is being held open, so
	// they do not interleave with the test output.
	var printIncoming atomic.Bool
	var tempLn *tempListener
	if autoDetected || keepOpen {
		fmt.Println("Step 1: checking that something is listening on port", port, "on this machine")
		if !isLocalPortOpen(port) {
			fmt.Println("   the node is not running on this machine; opening a temporary test listener on port", port)
			if runtime.GOOS == "windows" {
				fmt.Println("   (if Windows asks whether to allow dputil through the firewall, click Allow)")
			}
			ln, err := startTempListener(port, func(remote net.Addr) {
				if printIncoming.Load() {
					fmt.Println(time.Now().Format("15:04:05"), "incoming connection from", remote)
				}
			})
			if err != nil {
				fmt.Println("   could not open port", port, "-", err)
				fmt.Println("   Another program may be using it. Stop it, or start the node, and try again.")
				return
			}
			tempLn = ln
			defer tempLn.Close() // closing twice is harmless
			fmt.Println("   ok, temporary listener is open")
		} else {
			fmt.Println("   ok, something (normally the node) is listening locally on port", port)
		}
		fmt.Println("")
	}

	runConnectTest(port, ipArg, autoDetected, tempLn)

	if !keepOpen {
		return
	}
	fmt.Println("")
	if tempLn == nil {
		fmt.Println("-listen: port", port, "is served by another program (normally the node), so dputil has")
		fmt.Println("nothing to keep open; the port stays reachable for as long as that program runs.")
		return
	}
	printIncoming.Store(true)
	fmt.Println("-listen: keeping TCP port", port, "open on all interfaces for manual testing, e.g. run")
	fmt.Println("'dputil checkconnect YOUR_PUBLIC_IP' on another network. Incoming connections are printed")
	fmt.Println("below. Press Ctrl+C (or close this window) to stop.")
	fmt.Println("")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	tempLn.Close()
	fmt.Println("")
	fmt.Println("Stopped; port", port, "closed.")
}

// runConnectTest finds the target (auto mode) or uses ipArg, dials it, explains the outcome, traces on
// failure and prints the final verdict. It never closes tempLn; checkConnect owns it.
func runConnectTest(port int, ipArg string, autoDetected bool, tempLn *tempListener) {
	// The temp listener only tells us something when the dial targets this network's own public IP.
	ownListener := autoDetected && tempLn != nil

	var target net.IP
	if autoDetected {
		fmt.Println("Step 2: finding this network's public IP address")
		target = findPublicIP(port)
		if target == nil {
			return
		}
		fmt.Println("   Public IP:", target)
	} else {
		target = net.ParseIP(ipArg)
		if target == nil {
			fmt.Println("Invalid IP_ADDRESS:", ipArg)
			return
		}
		if classifyIP(target) != ipPublic {
			fmt.Println("Note:", target, "is not a public internet address, so this only tests reachability inside your own network.")
		}
	}

	addr := net.JoinHostPort(target.String(), strconv.Itoa(port))

	// finish prints the verdict last, so it is never buried above the trace output.
	finish := func(reachable bool, lines ...string) {
		verdict := "NOT REACHABLE"
		if reachable {
			verdict = "REACHABLE"
		}
		fmt.Println("")
		fmt.Println("==================================================================")
		fmt.Println(" FINAL RESULT:", verdict, "-", addr)
		for _, l := range lines {
			fmt.Println(" " + l)
		}
		fmt.Println("==================================================================")
	}
	fixLine := "Fix: forward TCP port " + strconv.Itoa(port) + " (TCP only) on your router to " + localIPDescription() + ","
	fixLine2 := "     and allow TCP port " + strconv.Itoa(port) + " in this machine's firewall (and cloud security group, if any)."

	fmt.Println("")
	fmt.Printf("Step 3: connecting to %s (timeout %v)\n", addr, checkConnectTimeout)
	conn, err := net.DialTimeout("tcp", addr, checkConnectTimeout)
	if err == nil {
		conn.Close()
		if ownListener && !tempLn.waitAccepted(acceptConfirmTimeout) {
			// The dial succeeded but never arrived at our own listener: some other device at the public IP
			// (typically the router itself) answered on this port.
			finish(false,
				"Something answered on port "+strconv.Itoa(port)+", but it was not this machine -",
				"usually the router itself or another device on your network.",
				fixLine)
			return
		}
		lines := []string{"Port " + strconv.Itoa(port) + " accepts connections at public IP " + target.String() + "."}
		if autoDetected {
			lines = append(lines,
				"This was tested from inside your own network. For a definitive answer, run",
				"'dputil checkconnect "+target.String()+"' from a different network (e.g. a phone hotspot).")
		}
		finish(true, lines...)
		return
	}

	fmt.Println("")
	fmt.Println("Connection failed:", err)
	explainDialFailure(classifyDialError(err), port, ownListener)

	fmt.Println("")
	fmt.Println("Step 4: tracing the network path to", target, "to show where packets stop")
	runTraceRoute(target, autoDetected)

	lines := []string{"Nothing on the internet can connect to this node on port " + strconv.Itoa(port) + " yet.", fixLine, fixLine2}
	if autoDetected {
		lines = append(lines,
			"If that is already done, your router may not support connecting to its own public IP",
			"from inside; confirm by running 'dputil checkconnect "+target.String()+"' from another network.")
	}
	finish(false, lines...)
}

// localIPDescription names the address a router port forward must point to, for fix instructions.
func localIPDescription() string {
	if ip := localLANIP(); ip != nil {
		return "this machine's local IP (" + ip.String() + ")"
	}
	return "this machine's local IP"
}

// isLocalPortOpen reports whether something on this machine accepts TCP connections on port.
func isLocalPortOpen(port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), localListenTimeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// tempListener stands in for the node when it is not running, so reachability can be tested without
// starting it. It accepts and immediately closes connections, counting them so the test can confirm
// that a successful dial really reached this machine.
type tempListener struct {
	ln       net.Listener
	accepted chan struct{}
}

// startTempListener listens on all interfaces. onAccept, if non-nil, is called with the remote address
// of each incoming connection.
func startTempListener(port int, onAccept func(remote net.Addr)) (*tempListener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	t := &tempListener{ln: ln, accepted: make(chan struct{}, 1)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			if onAccept != nil {
				onAccept(c.RemoteAddr())
			}
			c.Close()
			select {
			case t.accepted <- struct{}{}:
			default:
			}
		}
	}()
	return t, nil
}

// waitAccepted reports whether the listener has accepted a connection, waiting up to timeout.
func (t *tempListener) waitAccepted(timeout time.Duration) bool {
	select {
	case <-t.accepted:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (t *tempListener) Close() { t.ln.Close() }

// localLANIP returns the address of the interface this machine uses for internet traffic, which is
// what a router port forward must target. Connecting a UDP socket only selects a route; no packet is sent.
func localLANIP() net.IP {
	conn, err := net.Dial("udp", "192.0.2.1:9") // TEST-NET-1, never contacted
	if err != nil {
		return nil
	}
	defer conn.Close()
	if a, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return a.IP
	}
	return nil
}

// findPublicIP finds the IP that external machines see. It asks public IP-echo services (the only
// source that is right behind a VPN or provider NAT), and the router over UPnP / NAT-PMP, and compares
// the two: a mismatch or a non-public router address explains why inbound connections cannot arrive.
// Without an echo answer it falls back to the router, then to a public address bound to this machine.
// It prints guidance and returns nil when no usable public IP can be found.
func findPublicIP(port int) net.IP {
	extIP, extErr := externalIP()
	switch {
	case extErr == nil:
		fmt.Println("   the internet sees this machine as", extIP, "(from", ipEchoURLsEnv+")")
	case errors.Is(extErr, errNoIPEchoURLs):
		fmt.Println("   (to also show the IP the internet sees - which differs behind a VPN - set", ipEchoURLsEnv)
		fmt.Println("    to one or more comma-separated URLs that reply with your IP as plain text)")
	default:
		fmt.Println("   IP lookup via", ipEchoURLsEnv, "failed:", extErr)
	}

	fmt.Println("   asking your router (UPnP / NAT-PMP), this can take a few seconds...")
	routerIP, method, routerErr := routerExternalIP()
	if routerErr == nil {
		fmt.Println("   router found via", method, "- it reports its public IP as", routerIP)
	} else {
		fmt.Println("   no router answered:", routerErr)
	}

	if routerErr == nil {
		switch classifyIP(routerIP) {
		case ipCGNAT:
			fmt.Println("")
			fmt.Println("   WARNING: your internet provider uses carrier-grade NAT (router address", routerIP, "is in 100.64.0.0/10).")
			fmt.Println("   Your router does not have its own public IP, so nobody on the internet can connect in,")
			fmt.Println("   whatever you configure at home. Ask your provider for a public (static or dynamic) IPv4")
			fmt.Println("   address, or run the node on a server that has one.")
		case ipPrivate, ipLocalOnly:
			fmt.Println("")
			fmt.Println("   WARNING: your router's own internet-side address", routerIP, "is a private address.")
			fmt.Println("   This usually means two routers in a row (e.g. provider modem + your own router).")
			fmt.Println("   Put the provider modem in bridge mode, or forward TCP port", port, "on BOTH devices.")
		case ipPublic:
			if extErr == nil && !routerIP.Equal(extIP) {
				fmt.Println("")
				fmt.Println("   WARNING: your router's public IP is", routerIP, "but the internet sees you as", extIP.String()+".")
				fmt.Println("   Your traffic is going out through a VPN or proxy. Peers connecting to", extIP, "reach the")
				fmt.Println("   VPN, not this machine. Turn the VPN off (or exclude the node from it) and test again.")
			}
		}
	}

	switch {
	case extErr == nil:
		return extIP
	case routerErr == nil && classifyIP(routerIP) == ipPublic:
		return routerIP
	}
	if ip := localPublicIP(); ip != nil {
		fmt.Println("   this machine has a public IP directly on a network interface:", ip)
		return ip
	}

	fmt.Println("")
	fmt.Println("Could not find your public IP automatically. Look it up in your router's admin page or your")
	fmt.Println("cloud provider's console, then run:")
	fmt.Println("   dputil checkconnect YOUR_PUBLIC_IP")
	return nil
}

// ipEchoURLsEnv names the environment variable holding a comma-separated list of IP-echo URLs: services
// that answer a GET with the caller's IP as plain text. No service is built in; the node runner chooses
// which (if any) to trust. Several are asked in parallel and the most common answer wins, so one wrong
// or unavailable service does not decide the result.
const ipEchoURLsEnv = "DP_IP_ECHO_URLS"

const ipEchoTimeout = 8 * time.Second

var errNoIPEchoURLs = errors.New(ipEchoURLsEnv + " is not set")

func ipEchoURLs() []string {
	var urls []string
	for _, u := range strings.Split(os.Getenv(ipEchoURLsEnv), ",") {
		if u = strings.TrimSpace(u); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

// externalIP returns this machine's IPv4 address as seen from the internet, using the IP-echo URLs
// configured in DP_IP_ECHO_URLS. Only a plain GET is sent; no identifying data. IPv4 is forced because
// the node advertises and peers dial over IPv4.
func externalIP() (net.IP, error) {
	ipEchoServices := ipEchoURLs()
	if len(ipEchoServices) == 0 {
		return nil, errNoIPEchoURLs
	}
	dialer := &net.Dialer{Timeout: ipEchoTimeout}
	client := &http.Client{
		Timeout: ipEchoTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		},
	}
	type answer struct {
		ip  net.IP
		err error
	}
	ch := make(chan answer, len(ipEchoServices))
	for _, url := range ipEchoServices {
		go func(url string) {
			ip, err := fetchEchoIP(client, url)
			ch <- answer{ip, err}
		}(url)
	}
	var answers []net.IP
	var lastErr error
	for range ipEchoServices {
		a := <-ch
		if a.err != nil {
			lastErr = a.err
			continue
		}
		answers = append(answers, a.ip)
	}
	if ip := mostCommonIP(answers); ip != nil {
		return ip, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no answer")
	}
	return nil, lastErr
}

func fetchEchoIP(client *http.Client, url string) (net.IP, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("%s: not an IPv4 address", url)
	}
	return ip.To4(), nil
}

// mostCommonIP returns the IP reported most often, preferring the earliest on a tie; nil if none.
func mostCommonIP(ips []net.IP) net.IP {
	var best net.IP
	bestCount := 0
	for i, ip := range ips {
		count := 0
		for _, other := range ips[i:] {
			if ip.Equal(other) {
				count++
			}
		}
		if count > bestCount {
			best, bestCount = ip, count
		}
	}
	return best
}

func routerExternalIP() (net.IP, string, error) {
	type result struct {
		ip     net.IP
		method string
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		n := nat.Any()
		ip, err := n.ExternalIP()
		ch <- result{ip, n.String(), err}
	}()
	select {
	case r := <-ch:
		if r.err == nil && r.ip == nil {
			r.err = errors.New("router returned no address")
		}
		return r.ip, r.method, r.err
	case <-time.After(routerDiscoveryTimeout):
		return nil, "", fmt.Errorf("timed out after %v", routerDiscoveryTimeout)
	}
}

func localPublicIP() net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil && classifyIP(ip4) == ipPublic {
			return ip4
		}
	}
	return nil
}

// explainDialFailure says in plain words what the dial error means; the fix itself is printed in the
// final result.
func explainDialFailure(kind dialFailure, port int, tempListenerOpen bool) {
	switch kind {
	case dialRefused:
		fmt.Println("   The address answered but refused the connection on port", port, "- the packets got there,")
		if tempListenerOpen {
			fmt.Println("   but this machine was listening, so the router is not forwarding port", port, "to it.")
		} else {
			fmt.Println("   but nothing accepted them. Usually the router has no port forward for", port, "to the")
			fmt.Println("   node machine, or the node is not running / not listening on that port.")
		}
	case dialTimeout:
		fmt.Println("   No answer at all - something along the way silently dropped the connection. Usually a")
		fmt.Println("   firewall (on this machine, the router, or the cloud provider's security group) is blocking")
		fmt.Println("   port", port, "or the router has no port forward for it.")
	case dialUnreachable:
		fmt.Println("   The network reported the address as unreachable - there is no route to it from here.")
		fmt.Println("   Check that the IP is correct and that this machine has a working internet connection.")
	default:
		fmt.Println("   Unexpected error; check the IP and port and try again.")
	}
}

// runTraceRoute shells out to the OS trace tool (no raw-socket privileges needed) and streams its output.
// ownPublicIP means ip is this network's own public address, which belongs to the home router.
func runTraceRoute(ip net.IP, ownPublicIP bool) {
	var name string
	var args []string
	if runtime.GOOS == "windows" {
		name, args = "tracert", []string{"-d", "-h", strconv.Itoa(traceRouteMaxHops), "-w", "1000", ip.String()}
	} else {
		name, args = "traceroute", []string{"-n", "-m", strconv.Itoa(traceRouteMaxHops), "-w", "1", "-q", "1", ip.String()}
	}
	if _, err := exec.LookPath(name); err != nil {
		fmt.Println("   '" + name + "' is not installed, skipping the trace.")
		if runtime.GOOS == "linux" {
			fmt.Println("   Install it with e.g. 'sudo apt install traceroute' and run this command again.")
		}
		return
	}
	fmt.Println("   How to read this: each line is one router on the way. Lines with '*' did not answer.")
	fmt.Println("   - If the last line that answered is", ip, "itself, the path is fine and the port is blocked")
	fmt.Println("     at the destination (port forward / firewall).")
	fmt.Println("   - If answers stop earlier, the last answering address is where the traffic stopped.")
	fmt.Println("   - Tracing your own public IP from inside your network usually ends at your router after 1 hop.")
	fmt.Println("")

	ctx, cancel := context.WithTimeout(context.Background(), traceRouteTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Println("   trace failed:", err)
		return
	}
	if err := cmd.Start(); err != nil {
		fmt.Println("   trace failed:", err)
		return
	}

	var (
		lastHop      int
		lastHopIP    string
		silentInRow  int
		reachedDest  bool
		stoppedEarly bool
	)
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Println(line)
		hop, hopIP, isHop := parseTraceHop(line)
		if !isHop {
			continue
		}
		if hopIP == "" {
			silentInRow++
			if silentInRow >= traceRouteSilentHopsToStop {
				stoppedEarly = true
				cancel()
				break
			}
			continue
		}
		silentInRow = 0
		lastHop, lastHopIP = hop, hopIP
		if hopIP == ip.String() {
			reachedDest = true
		}
	}
	waitErr := cmd.Wait()

	fmt.Println("")
	switch {
	case reachedDest && ownPublicIP:
		fmt.Println("TRACE SUMMARY:", ip, "is your own router (it holds your public IP), reached at hop", strconv.Itoa(lastHop)+".")
		fmt.Println("               The router received the connection but did not pass it on to this machine.")
	case reachedDest:
		fmt.Println("TRACE SUMMARY: the path reaches", ip, "(hop", strconv.Itoa(lastHop)+"), so the network route is fine;")
		fmt.Println("               the connection is being blocked at the destination (port forward / firewall).")
	case lastHopIP != "":
		fmt.Println("TRACE SUMMARY: the last router that answered was", lastHopIP, "at hop", strconv.Itoa(lastHop)+";")
		fmt.Println("               traffic stopped after it, before reaching", ip.String()+".")
	default:
		fmt.Println("TRACE SUMMARY: no router on the way answered. Many networks block trace replies, so this alone")
		fmt.Println("               does not locate the problem; rely on the RESULT explanation above.")
	}
	if stoppedEarly {
		fmt.Println("               (trace stopped after", traceRouteSilentHopsToStop, "silent hops in a row)")
	} else if waitErr != nil && ctx.Err() != nil {
		fmt.Println("               (trace stopped after", traceRouteTimeout.String()+")")
	} else if waitErr != nil {
		fmt.Println("               (trace tool error:", waitErr.Error()+")")
	}
}

// parseTraceHop extracts the hop number and the answering IP from one line of tracert / traceroute
// -n output. hopIP is "" for a hop where no router answered. isHop is false for header/footer lines.
//
//	Windows:  "  3    12 ms    11 ms    12 ms  203.0.113.1"   "  4     *        *        *     Request timed out."
//	Unix:     " 3  203.0.113.1  12.345 ms"                    " 4  *"
func parseTraceHop(line string) (hop int, hopIP string, isHop bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, "", false
	}
	hop, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, "", false
	}
	for _, f := range fields[1:] {
		f = strings.Trim(f, "[]()")
		if ip := net.ParseIP(f); ip != nil {
			return hop, ip.String(), true
		}
	}
	return hop, "", true
}
