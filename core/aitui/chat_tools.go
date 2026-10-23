package aitui

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/KKingZero/ARK/pkg/agent"
	"github.com/KKingZero/ARK/pkg/llm"
	pb "github.com/KKingZero/ARK/pkg/pb"
	tea "github.com/charmbracelet/bubbletea"
	openai "github.com/sashabaranov/go-openai"
)

const chatToolRounds = 6

type textCall struct {
	Name string
	Args map[string]string
}

// runChatTools runs one Normal-mode turn. bash runs on this host.
// Operator catalog tools run when the operator is connected.
// High-risk operator tools still go through the approval gate.
func runChatTools(ctx context.Context, llmCfg llm.Config, agentCfg *agent.Config, messages []openai.ChatCompletionMessage, ch chan<- tea.Msg) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	var client *agent.Client
	var execer *agent.Executor
	sid := ""
	if agentCfg != nil {
		c, err := agent.Connect(agentCfg)
		if err != nil {
			sendAgentMsg(ctx, ch, agentEventMsg{line: "operator: " + err.Error()})
		} else {
			defer c.Close()
			if err := c.StartSubscribe(ctx); err != nil {
				sendAgentMsg(ctx, ch, agentEventMsg{line: "operator: " + err.Error()})
			} else {
				client = c
				if resp, err := client.ListSessions(ctx, &pb.ListSessionsRequest{}); err == nil && len(resp.Sessions) == 1 {
					sid = resp.Sessions[0].SessionId
				}
				execer = &agent.Executor{
					Client:     client,
					OnApproval: approvalCallback(ctx, ch),
					OnLog: func(msg string) {
						sendAgentMsg(ctx, ch, agentEventMsg{line: msg})
					},
				}
			}
		}
	}

	brain := agent.NewLLM(agent.LLMConfig{
		BaseURL: llmCfg.BaseURL,
		APIKey:  llmCfg.APIKey,
		Model:   llmCfg.Model,
	})
	var added []openai.ChatCompletionMessage

	for round := 0; round < chatToolRounds; round++ {
		select {
		case <-ctx.Done():
			sendAgentMsg(ctx, ch, agentEventMsg{done: true, err: ctx.Err(), history: added})
			return
		default:
		}

		msg, err := brain.ChatWithTools(ctx, messages, chatToolDefs())
		if err != nil {
			msg, err = brain.ChatWithTools(ctx, messages, nil)
		}
		if err != nil {
			sendAgentMsg(ctx, ch, agentEventMsg{done: true, err: err, history: added})
			return
		}

		calls, prose := callsFromMessage(msg)
		if len(calls) == 0 {
			messages = append(messages, msg)
			added = append(added, msg)
			sendAgentMsg(ctx, ch, agentEventMsg{done: true, reply: msg.Content, history: added})
			return
		}

		if prose != "" {
			sendAgentMsg(ctx, ch, agentEventMsg{line: prose})
		}
		assistant := openai.ChatCompletionMessage{
			Role:      openai.ChatMessageRoleAssistant,
			Content:   prose,
			ToolCalls: msg.ToolCalls,
		}
		messages = append(messages, assistant)
		added = append(added, assistant)

		var results []string
		structured := len(msg.ToolCalls) > 0
		for _, call := range calls {
			line := strings.TrimSpace(call.Name + " " + truncate(call.ArgsJSON, 160))
			sendAgentMsg(ctx, ch, agentEventMsg{line: line})
			result, callErr := execChatTool(ctx, client, execer, call.Name, call.ArgsJSON, sid)
			toolContent := result
			if callErr != nil {
				if toolContent != "" {
					toolContent += "\n"
				}
				toolContent += "ERROR: " + callErr.Error()
				sendAgentMsg(ctx, ch, agentEventMsg{line: call.Name + " failed: " + callErr.Error()})
			} else {
				sendAgentMsg(ctx, ch, agentEventMsg{line: truncate(result, 300)})
			}
			results = append(results, call.Name+": "+truncate(toolContent, 4000))
			if structured {
				tm := openai.ChatCompletionMessage{
					Role:       openai.ChatMessageRoleTool,
					Content:    toolContent,
					ToolCallID: call.ID,
					Name:       call.Name,
				}
				messages = append(messages, tm)
				added = append(added, tm)
			}
		}
		if !structured {
			note := openai.ChatCompletionMessage{
				Role:    openai.ChatMessageRoleUser,
				Content: "Tool results:\n" + strings.Join(results, "\n"),
			}
			messages = append(messages, note)
			added = append(added, note)
		}
	}

	stop := openai.ChatCompletionMessage{
		Role:    openai.ChatMessageRoleAssistant,
		Content: "Stopped after 6 tool rounds.",
	}
	added = append(added, stop)
	sendAgentMsg(ctx, ch, agentEventMsg{done: true, reply: stop.Content, history: added})
}

type parsedCall struct {
	ID       string
	Name     string
	ArgsJSON string
}

func callsFromMessage(msg openai.ChatCompletionMessage) ([]parsedCall, string) {
	if len(msg.ToolCalls) > 0 {
		out := make([]parsedCall, 0, len(msg.ToolCalls))
		for _, tc := range msg.ToolCalls {
			out = append(out, parsedCall{
				ID:       tc.ID,
				Name:     tc.Function.Name,
				ArgsJSON: tc.Function.Arguments,
			})
		}
		return out, strings.TrimSpace(msg.Content)
	}
	textCalls, prose := parseToolMarkup(msg.Content)
	out := make([]parsedCall, 0, len(textCalls))
	for _, c := range textCalls {
		raw, err := json.Marshal(c.Args)
		if err != nil {
			raw = []byte("{}")
		}
		out = append(out, parsedCall{Name: c.Name, ArgsJSON: string(raw)})
	}
	return out, strings.TrimSpace(prose)
}

// parseToolMarkup pulls <tool_call><function=name><parameter=key>value</parameter></function></tool_call>
// blocks out of model text. Models that cannot emit API tool calls use this shape.
func parseToolMarkup(s string) ([]textCall, string) {
	var calls []textCall
	var prose strings.Builder
	for {
		i := strings.Index(s, "<tool_call>")
		if i < 0 {
			prose.WriteString(s)
			break
		}
		prose.WriteString(s[:i])
		rest := s[i+len("<tool_call>"):]
		j := strings.Index(rest, "</tool_call>")
		if j < 0 {
			prose.WriteString("<tool_call>")
			prose.WriteString(rest)
			break
		}
		if call, ok := parseToolBlock(rest[:j]); ok {
			calls = append(calls, call)
		}
		s = rest[j+len("</tool_call>"):]
	}
	return calls, strings.TrimSpace(prose.String())
}

func parseToolBlock(block string) (textCall, bool) {
	const open = "<function="
	i := strings.Index(block, open)
	if i < 0 {
		return textCall{}, false
	}
	rest := block[i+len(open):]
	gt := strings.Index(rest, ">")
	if gt < 0 {
		return textCall{}, false
	}
	name := strings.TrimSpace(rest[:gt])
	if name == "" {
		return textCall{}, false
	}
	body := rest[gt+1:]
	args := map[string]string{}
	for {
		p := strings.Index(body, "<parameter=")
		if p < 0 {
			break
		}
		body = body[p+len("<parameter="):]
		gt := strings.Index(body, ">")
		end := strings.Index(body, "</parameter>")
		if gt < 0 || end < 0 || end < gt {
			break
		}
		key := strings.TrimSpace(body[:gt])
		val := body[gt+1 : end]
		if key != "" {
			args[key] = val
		}
		body = body[end+len("</parameter>"):]
	}
	return textCall{Name: name, Args: args}, true
}

func chatToolDefs() []openai.Tool {
	tools := agent.OpenAITools()
	tools = append(tools, openai.Tool{
		Type: openai.ToolTypeFunction,
		Function: &openai.FunctionDefinition{
			Name:        "bash",
			Description: "Run a shell command on this host",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command": map[string]any{"type": "string", "description": "Shell command to run"},
				},
				"required": []string{"command"},
			},
		},
	})
	return tools
}

func execChatTool(ctx context.Context, client *agent.Client, execer *agent.Executor, name, argsJSON, sid string) (string, error) {
	if name == "bash" || name == "shell" {
		return runLocalBash(ctx, argString(argsJSON, "command"))
	}
	if client == nil || execer == nil {
		return "", fmt.Errorf("%s needs the operator (/serve)", name)
	}
	if tool, ok := agent.LookupTool(name); ok && agent.RequiresApproval(tool) && !client.HasApproverSeat() {
		return "", fmt.Errorf("approver seat required for %s", name)
	}
	return execer.RunTool(ctx, name, argsJSON, sid)
}

func argString(argsJSON, key string) string {
	var m map[string]any
	if json.Unmarshal([]byte(argsJSON), &m) != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func runLocalBash(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", fmt.Errorf("empty command")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, "bash", "-c", command)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 12000 {
		text = text[:12000] + "\n..."
	}
	if err != nil {
		if text == "" {
			return "", err
		}
		return text, err
	}
	if text == "" {
		return "(no output)", nil
	}
	return text, nil
}
