package server

import (
	"fmt"
	"strings"
	"testing"

	pb "github.com/KKingZero/ARK/pkg/pb"
	"google.golang.org/protobuf/proto"
)

func TestApprovalTextIncludesShellCommand(t *testing.T) {
	data, err := proto.Marshal(&pb.ShellTask{Command: "whoami"})
	if err != nil {
		t.Fatal(err)
	}
	got := approvalText(pb.TaskType_TASK_SHELL, "sess-1", data)
	if got != "TASK_SHELL on session sess-1: whoami" {
		t.Fatalf("%q", got)
	}
}

func TestApprovalTextOmitsUploadBytes(t *testing.T) {
	body := []byte("secret-bytes-not-for-the-approver")
	data, err := proto.Marshal(&pb.FileUploadTask{RemotePath: "note.txt", Data: body})
	if err != nil {
		t.Fatal(err)
	}
	got := approvalText(pb.TaskType_TASK_FILE_UPLOAD, "sess-1", data)
	if strings.Contains(got, "secret-bytes") {
		t.Fatalf("file bytes leaked: %q", got)
	}
	if !strings.Contains(got, "note.txt") || !strings.Contains(got, fmt.Sprintf("%d bytes", len(body))) {
		t.Fatalf("%q", got)
	}
}

func TestApprovalTextKeepsTypeWhenPayloadIsGarbage(t *testing.T) {
	got := approvalText(pb.TaskType_TASK_SHELL, "sess-1", []byte{0xff, 0x00})
	if got != "TASK_SHELL on session sess-1" {
		t.Fatalf("%q", got)
	}
}
