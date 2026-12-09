package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	nbmgmtgrpc "github.com/netbirdio/netbird/shared/management/grpc"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestExtractNetworkMapFromSyncResponse(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	localKey := priv.PublicKey()

	t.Run("legacy NetworkMap returned directly", func(t *testing.T) {
		legacy := &proto.NetworkMap{Serial: 42}
		got, err := extractNetworkMapFromSyncResponse(context.Background(), &proto.SyncResponse{
			NetworkMap: legacy,
		}, localKey.String())
		require.NoError(t, err)
		require.Equal(t, uint64(42), got.GetSerial())
	})

	t.Run("ComponentNetworkMap envelope decoded when legacy NetworkMap is nil", func(t *testing.T) {
		peerKeyBytes := localKey[:]
		resp := &proto.SyncResponse{
			Version: int32(nbmgmtgrpc.ComponentNetworkMap),
			PeerConfig: &proto.PeerConfig{
				Fqdn: "haven-android.netbird.cloud",
			},
			NetworkMapEnvelope: &proto.NetworkMapEnvelope{
				Payload: &proto.NetworkMapEnvelope_Full{
					Full: &proto.NetworkMapComponentsFull{
						Serial: 7,
						Network: &proto.AccountNetwork{
							Serial: 7,
						},
						AccountSettings: &proto.AccountSettingsCompact{},
						DnsSettings:     &proto.DNSSettingsCompact{},
						DnsDomain:       "netbird.cloud",
						Peers: []*proto.PeerCompact{
							{
								WgPubKey: peerKeyBytes,
								DnsLabel: "haven-android",
							},
						},
					},
				},
			},
		}

		got, err := extractNetworkMapFromSyncResponse(context.Background(), resp, localKey.String())
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, uint64(7), got.GetSerial())
		require.True(t, got.GetRemotePeersIsEmpty())
	})

	t.Run("empty SyncResponse returns error", func(t *testing.T) {
		_, err := extractNetworkMapFromSyncResponse(context.Background(), &proto.SyncResponse{}, localKey.String())
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid msg, required network map")
	})
}
