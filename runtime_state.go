package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type runtimeState struct {
	ControlPort int    `json:"controlPort"`
	PID         int    `json:"pid"`
	Mode        string `json:"mode"`
}

func runtimeStatePath(dataDir string) string {
	return filepath.Join(dataDir, "runtime.json")
}

func saveRuntimeState(dataDir string, state runtimeState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return writeConfigFile(runtimeStatePath(dataDir), b)
}

func controlPortForData(dataDir string) int {
	var state runtimeState
	b, _, err := recoverConfigFile(runtimeStatePath(dataDir), func(content []byte) bool {
		return json.Unmarshal(content, &state) == nil && validRuntimeState(state)
	})
	if err != nil || b == nil || json.Unmarshal(b, &state) != nil || !validRuntimeState(state) {
		return controlPort
	}
	return state.ControlPort
}

func validRuntimeState(state runtimeState) bool {
	if state.ControlPort < 1 || state.ControlPort > 65535 || state.PID < 1 {
		return false
	}
	return state.Mode == "personal"
}

func removeRuntimeState(dataDir string) error {
	path := runtimeStatePath(dataDir)
	var result error
	for _, candidate := range []string{path, path + ".tmp", path + ".bak"} {
		if err := os.Remove(candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}
