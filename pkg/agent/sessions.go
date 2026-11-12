package agent

import pb "github.com/KKingZero/ARK/pkg/pb"

// SoleAliveSession returns the session id when exactly one row is alive.
// A dead-only list, or two alive rows, returns an empty id so the caller must name one.
func SoleAliveSession(list []*pb.SessionInfo) string {
	var id string
	for _, s := range list {
		if s == nil || !s.Alive || s.SessionId == "" {
			continue
		}
		if id != "" {
			return ""
		}
		id = s.SessionId
	}
	return id
}
