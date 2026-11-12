package agent

import (
	"os"
	"strings"
	"testing"
)

func TestFileUploadCapMatchesGRPCDefault(t *testing.T) {
	if maxUploadSize != 4<<20 {
		t.Fatalf("upload cap %d, default gRPC message cap is 4MB", maxUploadSize)
	}
	tool, ok := LookupTool("file_upload")
	if !ok || tool.BuildData == nil {
		t.Fatal("file_upload missing")
	}
	path := t.TempDir() + "/big"
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(maxUploadSize) + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, err = tool.BuildData(map[string]any{"local_path": path, "remote_path": "rel.bin"})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}
