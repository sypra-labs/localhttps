package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type delegate struct {
	Name      string    `json:"name"`
	TokenHash string    `json:"-"`
	CreatedAt time.Time `json:"createdAt"`
}

type delegateState struct {
	Delegates map[string]delegate `json:"delegates"`
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) loadDelegates() error {
	b, _, err := recoverConfigFile(filepath.Join(m.dataDir, "delegates.json"), func(content []byte) bool {
		var candidate delegateState
		return json.Unmarshal(content, &candidate) == nil
	})
	if err != nil {
		return fmt.Errorf("recover delegates: %w", err)
	}
	if b == nil {
		return nil
	}
	var state delegateState
	if err := json.Unmarshal(b, &state); err != nil {
		return fmt.Errorf("read delegates: %w", err)
	}
	if state.Delegates != nil {
		m.delegates = state.Delegates
	}
	return nil
}

func (m *Manager) saveDelegatesLocked() error {
	b, err := json.MarshalIndent(delegateState{Delegates: m.delegates}, "", "  ")
	if err != nil {
		return err
	}
	return writeConfigFile(filepath.Join(m.dataDir, "delegates.json"), b)
}

func (m *Manager) createDelegate(name string) (delegate, string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !validNamespace(name) {
		return delegate{}, "", errors.New("delegate name must be a lowercase DNS label")
	}
	token, err := randomToken()
	if err != nil {
		return delegate{}, "", err
	}
	entry := delegate{Name: name, TokenHash: tokenHash(token), CreatedAt: time.Now().UTC()}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.delegates[name]; exists {
		return delegate{}, "", fmt.Errorf("delegate %q already exists", name)
	}
	m.delegates[name] = entry
	if err := m.saveDelegatesLocked(); err != nil {
		delete(m.delegates, name)
		return delegate{}, "", err
	}
	return entry, token, nil
}

func (m *Manager) removeDelegate(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.delegates[name]; !exists {
		return fmt.Errorf("delegate %q does not exist", name)
	}
	delete(m.delegates, name)
	return m.saveDelegatesLocked()
}

func (m *Manager) delegatesList() []delegate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	delegates := make([]delegate, 0, len(m.delegates))
	for _, entry := range m.delegates {
		delegates = append(delegates, delegate{Name: entry.Name, CreatedAt: entry.CreatedAt})
	}
	sort.Slice(delegates, func(i, j int) bool { return delegates[i].Name < delegates[j].Name })
	return delegates
}

func (m *Manager) isDelegateToken(token string) bool {
	hash := tokenHash(token)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, entry := range m.delegates {
		if entry.TokenHash == hash {
			return true
		}
	}
	return false
}
