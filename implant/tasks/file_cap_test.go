package tasks

import (
	"context"
	"os"
	"strings"
	"testing"

	pb "github.com/KKingZero/ARK/pkg/pb"
	"google.golang.org/protobuf/proto"
)

func TestFileDownloadRejectsOverBeaconCap(t *testing.T) {
	if maxFileSize >= 1<<20 {
		t.Fatalf("file cap %d does not fit in the 1 MiB beacon body", maxFileSize)
	}
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create("big")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(maxFileSize) + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	data, err := proto.Marshal(&pb.FileDownloadTask{RemotePath: "big"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = executeFileDownload(context.Background(), data)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}
