package group

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type pauseTestOutbound struct {
	tag       string
	dialCount atomic.Int32
}

func (o *pauseTestOutbound) Type() string     { return C.TypeDirect }
func (o *pauseTestOutbound) Tag() string      { return o.tag }
func (o *pauseTestOutbound) Network() []string { return []string{N.NetworkTCP} }
func (o *pauseTestOutbound) Dependencies() []string { return nil }
func (o *pauseTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dialCount.Add(1)
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}
func (o *pauseTestOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

type pauseTestOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *pauseTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.outbounds[tag]
	return out, ok
}

func TestURLTestStaysPausedAcrossOverlappingPauseWake(t *testing.T) {
	t.Parallel()

	const interval = 60 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := pause.WithDefaultManager(t.Context())
	pauseManager := service.FromContext[pause.Manager](ctx)
	history := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, history)

	leaf := &pauseTestOutbound{tag: "leaf"}
	manager := &pauseTestOutboundManager{outbounds: map[string]adapter.Outbound{
		leaf.tag: leaf,
	}}
	group, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, server.URL, interval, 50, time.Second, false)
	require.NoError(t, err)
	defer func() { require.NoError(t, group.Close()) }()

	group.PostStart()
	require.Eventually(t, func() bool {
		return history.LoadURLTestHistory(leaf.tag) != nil
	}, 2*time.Second, 10*time.Millisecond)

	group.Touch()
	pauseManager.DevicePause()
	pauseManager.NetworkPause()
	time.Sleep(30 * time.Millisecond)

	// NetworkWake while DevicePause is still active must NOT resume periodic checks.
	pauseManager.NetworkWake()
	afterPartialWake := leaf.dialCount.Load()
	time.Sleep(180 * time.Millisecond)
	require.Equal(t, afterPartialWake, leaf.dialCount.Load())

	// DeviceWake clears the last pause reason and resumes periodic checks.
	pauseManager.DeviceWake()
	require.Eventually(t, func() bool {
		group.Touch()
		return leaf.dialCount.Load() > afterPartialWake
	}, 500*time.Millisecond, 10*time.Millisecond)
}
