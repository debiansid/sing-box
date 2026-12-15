package clashapi

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type resourceDownloadOutbound struct {
	adapter.Outbound
	dialContext func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

func (o *resourceDownloadOutbound) Type() string { return "test" }
func (o *resourceDownloadOutbound) Tag() string  { return "test-out" }
func (o *resourceDownloadOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.dialContext(ctx, network, destination)
}

type resourceDownloadOutboundManager struct {
	adapter.OutboundManager
	defaultOutbound adapter.Outbound
}

func (m *resourceDownloadOutboundManager) Default() adapter.Outbound { return m.defaultOutbound }

func TestExternalUIResourceDownloadContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	called := false
	isResourceDownload := false
	isStartupDial := false
	outbound := &resourceDownloadOutbound{dialContext: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
		called = true
		isResourceDownload = interrupt.IsResourceDownloadFromContext(dialCtx)
		isStartupDial = endpoint.IsStartupDialFromContext(dialCtx)
		cancel()
		return nil, ctx.Err()
	}}
	server := &Server{
		ctx:                   ctx,
		logger:                log.NewNOPFactory().NewLogger("test"),
		outbound:              &resourceDownloadOutboundManager{defaultOutbound: outbound},
		externalUIDownloadURL: "https://example.com/dashboard.zip",
	}
	require.ErrorIs(t, server.downloadExternalUI(), context.Canceled)
	require.True(t, called)
	require.True(t, isResourceDownload)
	require.True(t, isStartupDial)
}
