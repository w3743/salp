package pluginhost

import (
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

var nowFunc = time.Now

// UnmarshalManifestJSON parses a PluginManifest in canonical protojson form.
func UnmarshalManifestJSON(raw []byte) (*pb.PluginManifest, error) {
	m := &pb.PluginManifest{}
	if err := protojson.Unmarshal(raw, m); err != nil {
		return nil, err
	}
	return m, nil
}

// MarshalManifestJSON serialises a PluginManifest in canonical protojson form.
func MarshalManifestJSON(m *pb.PluginManifest) ([]byte, error) {
	return protojson.MarshalOptions{}.Marshal(m)
}
