package rpc

import (
	"context"
	"encoding/json"
	"net"
)

// ProxiedHeader is set on HTTP requests a forwarding node sends to its upstream
// nodes. A server that receives a request carrying it never forwards that request
// again, which prevents proxy loops (a node listing itself, or two forwarding
// nodes listing each other).
const ProxiedHeader = "X-QC-Proxied"

// Forwarder is consulted before the local service registry for every call
// (subscriptions excepted). When handled is false the call is served locally as
// usual. When handled is true, result (raw JSON) or err is returned to the caller;
// err may implement Error and DataError to control the JSON-RPC error code/data.
type Forwarder interface {
	Forward(ctx context.Context, method string, params json.RawMessage) (result json.RawMessage, handled bool, err error)
}

type proxiedCtxKey struct{}

// IsProxiedRequest reports whether the request in ctx was itself forwarded by
// another node (it arrived with ProxiedHeader set).
func IsProxiedRequest(ctx context.Context) bool {
	v, _ := ctx.Value(proxiedCtxKey{}).(bool)
	return v
}

// WithProxiedRequest marks ctx as carrying a forwarded request.
func WithProxiedRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, proxiedCtxKey{}, true)
}

// SetForwarder installs f as the server's call forwarder. Passing nil removes it.
// It should be called before the server starts serving requests.
func (s *Server) SetForwarder(f Forwarder) {
	s.services.setForwarder(f)
}

func (r *serviceRegistry) setForwarder(f Forwarder) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forwarder = f
}

func (r *serviceRegistry) getForwarder() Forwarder {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.forwarder
}

// StartIPCEndpointWithForwarder is StartIPCEndpoint with a forwarder installed
// before the listener starts accepting connections.
func StartIPCEndpointWithForwarder(ipcEndpoint string, apis []API, fwd Forwarder) (net.Listener, *Server, error) {
	return startIPCEndpoint(ipcEndpoint, apis, fwd)
}
