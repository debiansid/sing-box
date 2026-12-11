package route

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/miekg/dns"
)

type testIdleDNSTransport struct {
	adapter.DNSTransport
	tag      string
	keepIdle atomic.Bool
}

func (t *testIdleDNSTransport) Type() string                                   { return "test" }
func (t *testIdleDNSTransport) Tag() string                                    { return t.tag }
func (t *testIdleDNSTransport) Dependencies() []string                         { return nil }
func (t *testIdleDNSTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *testIdleDNSTransport) Close() error                                   { return nil }
func (t *testIdleDNSTransport) Reset()                                         {}
func (t *testIdleDNSTransport) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, nil
}
func (t *testIdleDNSTransport) CloseIdleConnections()            {}
func (t *testIdleDNSTransport) SetKeepIdleConnections(keep bool) { t.keepIdle.Store(keep) }

type testRefDNSTransportManager struct {
	adapter.DNSTransportManager
	transports map[string]*testIdleDNSTransport
	defaultTag string
}

func (m *testRefDNSTransportManager) Transports() []adapter.DNSTransport {
	result := make([]adapter.DNSTransport, 0, len(m.transports))
	for _, transport := range m.transports {
		result = append(result, transport)
	}
	return result
}

func (m *testRefDNSTransportManager) Transport(tag string) (adapter.DNSTransport, bool) {
	transport, loaded := m.transports[tag]
	return transport, loaded
}

func (m *testRefDNSTransportManager) Default() adapter.DNSTransport {
	return m.transports[m.defaultTag]
}

type testRefInboundManager struct{ adapter.InboundManager }

func (*testRefInboundManager) Inbounds() []adapter.Inbound { return nil }

type testRefServiceManager struct{ adapter.ServiceManager }

func (*testRefServiceManager) Services() []adapter.Service { return nil }

type testRefCertManager struct{ adapter.CertificateProviderManager }

func (*testRefCertManager) CertificateProviders() []adapter.CertificateProviderService { return nil }

type testRefNetworkManager struct{ adapter.NetworkManager }

func (*testRefNetworkManager) DefaultOptions() adapter.NetworkOptions { return adapter.NetworkOptions{} }

type testRefHTTPClientManager struct{ adapter.HTTPClientManager }

type testRefDynamicNode struct {
	outbound.Adapter
}

func (*testRefDynamicNode) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (*testRefDynamicNode) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
