package discovery

import (
	"encoding/json"
	"testing"

	"github.com/mirza-src/hearth/internal/auth"
)

func TestBuildAnnouncementsJSON(t *testing.T) {
	meetings := []auth.MeetingSummary{
		{
			ID:               "abc123",
			Title:            "Evening Chat",
			HostName:         "Mirza",
			AccessMode:       auth.AccessModeOpen,
			ParticipantCount: 2,
			CreatedAt:        "2026-12-22T22:00:00Z",
		},
	}
	pkts := BuildAnnouncements(meetings, "https://192.168.1.50:8443", "wss://192.168.1.50:8443/ws", "AA:BB:CC")
	if len(pkts) != 1 {
		t.Fatalf("expected 1 packet, got %d", len(pkts))
	}
	raw, err := json.Marshal(pkts[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["type"] != "hearth-announce" || decoded["v"] != float64(1) {
		t.Fatalf("unexpected header: %+v", decoded)
	}
	if decoded["meetingId"] != "abc123" || decoded["accessMode"] != "open" || decoded["certSha256"] != "AA:BB:CC" {
		t.Fatalf("unexpected fields: %+v", decoded)
	}
	if decoded["wsUrl"] != "wss://192.168.1.50:8443/ws" {
		t.Fatalf("unexpected wsUrl: %+v", decoded)
	}
}
