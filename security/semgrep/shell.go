package semgrepfixtures

import (
	"context"
	"os/exec"
)

func runDangerous(command string) {
	ctx := context.Background()
	// ruleid: ark-shell-string
	_, _ = exec.CommandContext(ctx, "bash", "-c", command).CombinedOutput()
}

func runLiteral() {
	ctx := context.Background()
	// ok: ark-shell-string
	_, _ = exec.CommandContext(ctx, "bash", "-c", "echo ok").CombinedOutput()
}

func allowShell(s string) string { return s }
