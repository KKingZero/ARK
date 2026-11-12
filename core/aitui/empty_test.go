package aitui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKingZero/ARK/core/theme"
	"github.com/KKingZero/ARK/pkg/agent"
	"github.com/KKingZero/ARK/pkg/llm"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func TestEmptyStateOfflinePointsAtServe(t *testing.T) {
	s := emptyState(false)
	if !strings.Contains(s, "/serve") {
		t.Fatal(s)
	}
	if !strings.Contains(s, "No active operation") {
		t.Fatal(s)
	}
	if strings.Contains(s, "ark serve") {
		t.Fatal("AI view must not tell users to type ark serve")
	}
}

func TestEmptyStateOnline(t *testing.T) {
	s := emptyState(true)
	if !strings.Contains(s, "Active operation") {
		t.Fatal(s)
	}
}

func TestThinkMarkWalksTheLogo(t *testing.T) {
	want := []string{"◈··", "·◈·", "··◈", "·◈·"}
	for i, w := range want {
		got := thinkMark(i)
		if got != w {
			t.Fatalf("frame %d: got %q want %q", i, got, w)
		}
	}
	if thinkGlyph(0) != "◈" || thinkGlyph(1) != "◇" || thinkGlyph(2) != "◈" {
		t.Fatalf("glyph %q %q %q", thinkGlyph(0), thinkGlyph(1), thinkGlyph(2))
	}
}

func TestTranscriptShowsLogoWhileBusy(t *testing.T) {
	m := model{busy: true}
	m.entries = []entry{{kind: entryUser, body: "hi"}}
	s := m.renderTranscript()
	if !strings.Contains(s, "◈··") {
		t.Fatal(s)
	}
	if strings.Contains(s, "working") {
		t.Fatal(s)
	}
}

func TestTranscriptHidesLogoDuringApproval(t *testing.T) {
	m := model{busy: true, pending: &pendingApproval{id: "1"}}
	m.entries = []entry{{kind: entryUser, body: "hi"}}
	if strings.Contains(m.renderTranscript(), "◈··") {
		t.Fatal(m.renderTranscript())
	}
}

func TestFooterUsesLogo(t *testing.T) {
	m := model{busy: true, thinkFrame: 1}
	s := m.renderFooter()
	if !strings.Contains(s, "·◈·") {
		t.Fatal(s)
	}
	if strings.Contains(s, "working") {
		t.Fatal(s)
	}
}

func TestAIAnswerUsesFill(t *testing.T) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	fill := lipgloss.NewStyle().Background(lipgloss.Color(theme.AIFill)).Render(" ")
	ai := renderEntry(entry{kind: entryAI, body: "answer"}, 40)
	user := renderEntry(entry{kind: entryUser, body: "hi"}, 40)
	code := fillCode(fill)
	if code == "" {
		t.Fatal("expected a background sequence")
	}
	if !strings.Contains(ai, code) {
		t.Fatal(ai)
	}
	if strings.Contains(user, code) {
		t.Fatal("user turn picked up the assistant fill")
	}
	if lipgloss.Width(strings.Split(ai, "\n")[0]) != 40 {
		t.Fatalf("bar width %d", lipgloss.Width(strings.Split(ai, "\n")[0]))
	}
}

func fillCode(styled string) string {
	const prefix = "\x1b["
	i := strings.Index(styled, prefix)
	if i < 0 {
		return ""
	}
	j := strings.Index(styled[i:], "m")
	if j < 0 {
		return ""
	}
	return styled[i : i+j+1]
}

func TestChatSystemPromptTracksOperator(t *testing.T) {
	off := model{}
	if off.chatSystemPrompt() != llm.ArkToolChatPrompt {
		t.Fatal(off.chatSystemPrompt())
	}
	on := model{opts: Options{AgentCfg: &agent.Config{}}}
	if on.chatSystemPrompt() != llm.ArkToolChatPrompt {
		t.Fatal("chat should use the live tool prompt")
	}
	on.modeIdx = 1
	if on.chatSystemPrompt() != agent.PlanSystemPrompt() {
		t.Fatal("plan mode stays plan-only")
	}
}

func TestModeBarDropsSubLabels(t *testing.T) {
	m := newModel(Options{})
	m.width = 80
	m.height = 40
	s := m.renderInputBox()
	for _, bad := range []string{"Propose", "Execute", "Chat"} {
		if strings.Contains(s, bad) {
			t.Fatalf("mode bar still has %q\n%s", bad, s)
		}
	}
	if !strings.Contains(s, "NORMAL") || !strings.Contains(s, "PLAN") || !strings.Contains(s, "AUTO") {
		t.Fatal(s)
	}
}

func TestParseToolMarkupRunsBashShape(t *testing.T) {
	in := "Checking tools.<tool_call><function=bash><parameter=command>echo ark-tool-ok</parameter><parameter=name>check</parameter></function></tool_call>"
	calls, prose := parseToolMarkup(in)
	if len(calls) != 1 || calls[0].Name != "bash" || calls[0].Args["command"] != "echo ark-tool-ok" {
		t.Fatalf("%#v", calls)
	}
	if strings.Contains(prose, "tool_call") || prose != "Checking tools." {
		t.Fatal(prose)
	}
}

func TestLocalBashRuns(t *testing.T) {
	out, err := runLocalBash(context.Background(), "echo ark-tool-ok")
	if err != nil {
		t.Fatal(err)
	}
	if out != "ark-tool-ok" {
		t.Fatal(out)
	}
}

func TestShellNameRunsOnThisHost(t *testing.T) {
	out, err := execChatTool(context.Background(), nil, nil, "shell", `{"command":"echo ark-host-shell"}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if out != "ark-host-shell" {
		t.Fatalf("shell ran somewhere else: %q", out)
	}
	if !strings.Contains(llm.ArkToolChatPrompt, "bash runs a shell command on this host") {
		t.Fatal(llm.ArkToolChatPrompt)
	}
	if !strings.Contains(sessionModes[0].Hint, "Tools run") {
		t.Fatal(sessionModes[0].Hint)
	}
}

func TestRunShellStaysOnTheImplant(t *testing.T) {
	_, err := execChatTool(context.Background(), nil, nil, "run_shell", `{"command":"echo ark-host-shell"}`, "")
	if err == nil || !strings.Contains(err.Error(), "operator") {
		t.Fatalf("run_shell executed locally: %v", err)
	}
}

func TestChatBashTimeoutIsTwoMinutes(t *testing.T) {
	if chatBashTimeout != 2*time.Minute {
		t.Fatalf("timeout %s", chatBashTimeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runLocalBash(ctx, "sleep 30")
	if err == nil {
		t.Fatal("expected the parent context to stop bash")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("bash ran %s", time.Since(start))
	}
}

func TestPlanModeDoesNotRunTools(t *testing.T) {
	m := model{modeIdx: 1}
	if m.currentMode() != ModePlan {
		t.Fatalf("mode %v", m.currentMode())
	}
	prompt := m.chatSystemPrompt()
	if prompt != agent.PlanSystemPrompt() {
		t.Fatal("plan mode left the plan prompt")
	}
	if strings.Contains(prompt, "Those calls run") {
		t.Fatal(prompt)
	}
	if !strings.Contains(prompt, "You cannot execute tools") {
		t.Fatal(prompt)
	}
	if !strings.Contains(sessionModes[1].Hint, "Nothing runs") {
		t.Fatal(sessionModes[1].Hint)
	}
}

func TestNavHelpGrammar(t *testing.T) {
	s := navHelpText()
	for _, want := range []string{"Esc", "Tab", "?", "/serve"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in %s", want, s)
		}
	}
}
