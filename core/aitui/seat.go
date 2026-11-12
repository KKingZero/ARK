package aitui

import (
	"context"
	"strings"
	"sync"

	"github.com/KKingZero/ARK/pkg/agent"
)

// operatorSeat keeps one mTLS pair open for the chat session.
type operatorSeat struct {
	mu     sync.Mutex
	key    string
	client *agent.Client
}

func (s *operatorSeat) clientFor(ctx context.Context, cfg *agent.Config) (*agent.Client, error) {
	if s == nil || cfg == nil {
		return nil, nil
	}
	key := strings.Join([]string{cfg.Server, cfg.Cert, cfg.Key, cfg.CA, cfg.ApproverCert, cfg.ApproverKey}, "\n")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil && s.key == key {
		return s.client, nil
	}
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
		s.key = ""
	}
	c, err := agent.Connect(cfg)
	if err != nil {
		return nil, err
	}
	if err := c.StartSubscribe(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	s.client = c
	s.key = key
	return c, nil
}

func (s *operatorSeat) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		_ = s.client.Close()
		s.client = nil
		s.key = ""
	}
}
