package listeners

import (
	"testing"
	"time"

	zcrypto "github.com/KKingZero/ARK/pkg/crypto"
	pb "github.com/KKingZero/ARK/pkg/pb"
	"google.golang.org/protobuf/proto"
)

// Beacon and Register share field 1 (implant id) but not the timestamp and HMAC
// field numbers. A beacon body must not verify as a register.
func TestBeaconWireIsNotARegister(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	ts := time.Now().UnixMilli()
	raw, err := proto.Marshal(&pb.Beacon{
		ImplantId: "imp-1",
		SessionId: "sess-1",
		Timestamp: ts,
		Hmac:      zcrypto.ComputeHMAC(secret, "imp-1", ts),
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := &pb.Register{}
	err = proto.Unmarshal(raw, reg)
	if err != nil || reg.ImplantId == "" || len(reg.Hmac) == 0 {
		return
	}
	if zcrypto.VerifyHMAC(secret, reg.ImplantId, reg.Timestamp, reg.Hmac, 8*3600) == nil {
		t.Fatal("beacon protobuf verified as a register")
	}
}
