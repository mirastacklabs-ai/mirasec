package valkeycache

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	valkeymock "github.com/valkey-io/valkey-go/mock"
	"go.uber.org/mock/gomock"
)

func TestGetEndpointScan_WithNativeDoCache(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	vk := valkeymock.NewClient(ctrl)
	c := NewWithNative(vk, 10*time.Second)
	payload := EndpointScan{Endpoint: "example.com:443", Protocols: []string{"TLS1.2"}}
	b, _ := json.Marshal(payload)
	// Expect DoCache called and return the serialized payload
	vk.EXPECT().DoCache(gomock.Any(), gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyString(string(b))))
	out, ok, err := c.GetEndpointScan(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("GetEndpointScan error: %v", err)
	}
	if !ok {
		t.Fatalf("expected found=true")
	}
	if len(out.Protocols) != 1 || out.Protocols[0] != "TLS1.2" {
		t.Fatalf("unexpected payload: %+v", out)
	}
}
