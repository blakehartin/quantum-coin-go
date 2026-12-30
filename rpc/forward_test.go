package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type testFwdErr struct{}

func (testFwdErr) Error() string          { return "upstream says no" }
func (testFwdErr) ErrorCode() int         { return 3 }
func (testFwdErr) ErrorData() interface{} { return "0xdead" }

// testForwarder forwards test_* calls except test_echo; test_fail returns an error.
type testForwarder struct{ calls []string }

func (f *testForwarder) Forward(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, bool, error) {
	if IsProxiedRequest(ctx) || !strings.HasPrefix(method, "test_") || method == "test_echo" {
		return nil, false, nil
	}
	f.calls = append(f.calls, method)
	if method == "test_fail" {
		return nil, true, testFwdErr{}
	}
	return json.RawMessage(`"forwarded:` + method + `"`), true, nil
}

func postRPC(t *testing.T, url, body string, proxied bool) string {
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if proxied {
		req.Header.Set(ProxiedHeader, "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := ioutil.ReadAll(resp.Body)
	return strings.TrimSpace(string(out))
}

func TestServerForwarder(t *testing.T) {
	server := newTestServer()
	fwd := &testForwarder{}
	server.SetForwarder(fwd)
	defer server.Stop()
	hs := httptest.NewServer(server)
	defer hs.Close()

	// Forwarded even though test_rets exists locally: forwarder has precedence.
	if got := postRPC(t, hs.URL, `{"jsonrpc":"2.0","id":1,"method":"test_rets"}`, false); got != `{"jsonrpc":"2.0","id":1,"result":"forwarded:test_rets"}` {
		t.Fatalf("got %s", got)
	}
	// Declined by the forwarder: served locally.
	if got := postRPC(t, hs.URL, `{"jsonrpc":"2.0","id":2,"method":"test_echo","params":["x",1]}`, false); got != `{"jsonrpc":"2.0","id":2,"result":{"String":"x","Int":1,"Args":null}}` {
		t.Fatalf("got %s", got)
	}
	// Forwarder errors keep their code and data.
	if got := postRPC(t, hs.URL, `{"jsonrpc":"2.0","id":3,"method":"test_fail"}`, false); got != `{"jsonrpc":"2.0","id":3,"error":{"code":3,"message":"upstream says no","data":"0xdead"}}` {
		t.Fatalf("got %s", got)
	}
	// Unknown method the forwarder handles.
	if got := postRPC(t, hs.URL, `{"jsonrpc":"2.0","id":4,"method":"test_nosuchmethod"}`, false); got != `{"jsonrpc":"2.0","id":4,"result":"forwarded:test_nosuchmethod"}` {
		t.Fatalf("got %s", got)
	}
	// Batches are forwarded item by item.
	got := postRPC(t, hs.URL, `[{"jsonrpc":"2.0","id":5,"method":"test_rets"},{"jsonrpc":"2.0","id":6,"method":"test_echo","params":["y",2]}]`, false)
	if !strings.Contains(got, `"id":5,"result":"forwarded:test_rets"`) || !strings.Contains(got, `"id":6,"result":{"String":"y"`) {
		t.Fatalf("got %s", got)
	}
	// A request carrying the proxied header is served locally (loop guard).
	if got := postRPC(t, hs.URL, `{"jsonrpc":"2.0","id":7,"method":"test_rets"}`, true); got != `{"jsonrpc":"2.0","id":7,"result":""}` {
		t.Fatalf("got %s", got)
	}
	if strings.Join(fwd.calls, ",") != "test_rets,test_fail,test_nosuchmethod,test_rets" {
		t.Fatalf("forwarded calls: %v", fwd.calls)
	}
}

func TestServerForwarderSkipsSubscriptions(t *testing.T) {
	server := newTestServer()
	fwd := &testForwarder{}
	server.SetForwarder(fwd)
	defer server.Stop()
	client := DialInProc(server)
	defer client.Close()

	ch := make(chan int)
	sub, err := client.Subscribe(context.Background(), "nftest", ch, "someSubscription", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	sub.Unsubscribe()
	if len(fwd.calls) != 0 {
		t.Fatalf("subscription calls forwarded: %v", fwd.calls)
	}
}
