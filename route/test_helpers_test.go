package route

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

type testIdleDNSTransport struct {
	adapter.DNSTransport
	tag      string
	keepIdle atomic.Bool
}

func (t *testIdleDNSTransport) Type() string                           { return "test" }
func (t *testIdleDNSTransport) Tag() string                            { return t.tag }
func (t *testIdleDNSTransport) Dependencies() []string                 { return nil }
func (t *testIdleDNSTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *testIdleDNSTransport) Close() error                           { return nil }
func (t *testIdleDNSTransport) Reset()                                 {}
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

type testL3DNSRouter struct {
	adapter.DNSRouter
	addresses   []netip.Addr
	domain      string
	options     adapter.DNSQueryOptions
	lookupCount int
}

func (r *testL3DNSRouter) Lookup(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.lookupCount++
	r.domain = domain
	r.options = options
	return r.addresses, nil
}

func (r *testL3DNSRouter) LookupReverseMapping(netip.Addr) (string, bool) {
	return "", false
}

func (*testL3DNSRouter) LookupECHPublicName(string) string {
	return ""
}

type testL3DNSTransportManager struct {
	adapter.DNSTransportManager
}

func (m *testL3DNSTransportManager) FakeIP() adapter.FakeIPTransport {
	return nil
}

type testL3Rule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r *testL3Rule) Match(*adapter.InboundContext) bool {
	return true
}

func (r *testL3Rule) Disabled() bool {
	return false
}

func (r *testL3Rule) String() string {
	return ""
}

func (r *testL3Rule) Action() adapter.RuleAction {
	return r.action
}

type testL3OutboundManager struct {
	adapter.OutboundManager
	defaultOutbound adapter.Outbound
	outbounds       map[string]adapter.Outbound
}

func (m *testL3OutboundManager) Default() adapter.Outbound {
	return m.defaultOutbound
}

func (m *testL3OutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

type testOutboundGroup struct {
	adapter.Outbound
	now        string
	selected   adapter.Outbound
	interrupts *quicCloseGroup
}

func (g *testOutboundGroup) Type() string {
	if g.Outbound != nil {
		return g.Outbound.Type()
	}
	return C.TypeSelector
}

func (g *testOutboundGroup) Tag() string {
	if g.Outbound != nil {
		return g.Outbound.Tag()
	}
	return "sel"
}

func (g *testOutboundGroup) Now() string {
	return g.now
}

func (g *testOutboundGroup) Selected(string) adapter.Outbound {
	return g.selected
}

func (g *testOutboundGroup) AttachConnection(closer io.Closer) func() {
	if g.interrupts != nil {
		return g.interrupts.AttachConnection(closer)
	}
	return func() {}
}

func (g *testOutboundGroup) All() []string {
	return []string{g.now}
}

type testFlowOutbound struct {
	outboundType string
	tag          string
}

func (o *testFlowOutbound) Type() string {
	return o.outboundType
}

func (o *testFlowOutbound) Tag() string {
	return o.tag
}

func (o *testFlowOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}
}

func (o *testFlowOutbound) Dependencies() []string {
	return nil
}

func (o *testFlowOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	panic("not implemented")
}

func (o *testFlowOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("not implemented")
}

func (o *testFlowOutbound) PreMatchFlow(string, netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (o *testFlowOutbound) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.Addr{}, netip.Addr{}
}

func (o *testFlowOutbound) PortMTU() uint32 {
	return 0
}

func (o *testFlowOutbound) AttachReturn(tun.Return) error {
	return nil
}

func (o *testFlowOutbound) DetachReturn(tun.Return) error {
	return nil
}

func (o *testFlowOutbound) WritePackets([][]byte) error {
	return nil
}

type testResolvingFlowOutbound struct {
	*testFlowOutbound
}
