package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type runtimeState struct {
	ControlPort int `json:"controlPort"`
}

func runtimeStatePath(dataDir string) string {
	return filepath.Join(dataDir, "runtime.json")
}

func saveRuntimeState(dataDir string, state runtimeState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := runtimeStatePath(dataDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, runtimeStatePath(dataDir))
}

func controlPortForData(dataDir string) int {
	b, err := os.ReadFile(runtimeStatePath(dataDir))
	if err != nil {
		return controlPort
	}
	var state runtimeState
	if json.Unmarshal(b, &state) != nil || state.ControlPort < 1 || state.ControlPort > 65535 {
		return controlPort
	}
	return state.ControlPort
}

func removeRuntimeState(dataDir string) error {
	err := os.Remove(runtimeStatePath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
