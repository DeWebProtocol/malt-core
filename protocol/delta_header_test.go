package protocol

import (
	"strings"
	"testing"
)

func TestDeltaHeaderBeforeConversion(t *testing.T) {
	invalid := "bad cid"
	for _, d := range []AuthenticationDelta{
		{Profile: "wrong", Changes: make([]AuthenticationChange, 128), PayloadCID: &invalid},
		{Profile: AuthenticationDeltaProfile, Changes: nil, PayloadCID: &invalid},
	} {
		if _, err := d.CoreChanges(); err == nil || !strings.Contains(err.Error(), "profile or changes") {
			t.Fatalf("header did not precede CID decoding: %v", err)
		}
	}
	raw := []byte(`{"profile":"wrong","changes":[{"label":"YQ==","after":"bad cid"}],"payload_cid":"bad cid"}`)
	if _, _, _, err := DecodeAuthenticationChanges(raw); err == nil || !strings.Contains(err.Error(), "profile or changes") {
		t.Fatalf("host header: %v", err)
	}
	if _, err := DecodeAuthenticationDelta(raw); err == nil || !strings.Contains(err.Error(), "profile or changes") {
		t.Fatalf("typed header: %v", err)
	}
}
