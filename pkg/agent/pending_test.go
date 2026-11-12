package agent

import (
	"testing"

	pb "github.com/KKingZero/ARK/pkg/pb"
)

func TestPickPendingMatchesOnlyTheNamedRow(t *testing.T) {
	rows := []*pb.ApprovalRequest{
		{Id: "old", SessionId: "sess-1", TaskDescription: "TASK_SHELL on session sess-1: id"},
		{Id: "new", SessionId: "sess-1", TaskDescription: "TASK_SHELL on session sess-1: whoami"},
		{Id: "other", SessionId: "sess-2", TaskDescription: "TASK_SHELL on session sess-2: hostname"},
	}
	got := pickPending(rows, "sess-1", "new")
	if got == nil || got.Id != "new" {
		t.Fatalf("%v", got)
	}
	if pickPending(rows, "sess-1", "") != nil {
		t.Fatal("empty id matched a row")
	}
	if pickPending(rows, "sess-1", "other") != nil {
		t.Fatal("matched another session")
	}
}

func TestSoleAliveSession(t *testing.T) {
	if got := SoleAliveSession([]*pb.SessionInfo{{SessionId: "dead", Alive: false}}); got != "" {
		t.Fatalf("dead row selected: %q", got)
	}
	if got := SoleAliveSession([]*pb.SessionInfo{
		{SessionId: "dead", Alive: false},
		{SessionId: "live", Alive: true},
	}); got != "live" {
		t.Fatalf("got %q", got)
	}
	if got := SoleAliveSession([]*pb.SessionInfo{
		{SessionId: "a", Alive: true},
		{SessionId: "b", Alive: true},
	}); got != "" {
		t.Fatalf("two alive rows selected %q", got)
	}
}
