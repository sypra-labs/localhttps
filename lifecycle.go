package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type serviceInfo struct {
	Status    string `json:"status"`
	Mode      string `json:"mode"`
	Namespace string `json:"namespace"`
}

func cliStart(args []string) error {
	if running, _ := serviceRunning(); running {
		return errors.New("LocalHTTPS is already running")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	dataDir, err := dataDirectory()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(filepath.Join(dataDir, "localhttps.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	cmd := exec.Command(executable, append([]string{"daemon"}, args...)...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	configureServiceProcess(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = cmd.Process.Release()
	_ = logFile.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if running, _ := serviceRunning(); running {
			fmt.Println("LocalHTTPS started.")
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("LocalHTTPS did not become ready; inspect %s", filepath.Join(dataDir, "localhttps.log"))
}

func cliStop(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: localhttps stop")
	}
	resp, err := controlRequest(http.MethodPost, "/v1/lifecycle/stop", nil)
	if err != nil {
		return fmt.Errorf("could not reach LocalHTTPS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		message, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(message)))
	}
	fmt.Println("LocalHTTPS stopping.")
	return nil
}

func cliStatus(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: localhttps status")
	}
	info, err := serviceInfoRequest()
	if err != nil {
		fmt.Println("LocalHTTPS is stopped.")
		return nil
	}
	fmt.Printf("LocalHTTPS is %s (%s mode, namespace %s).\n", info.Status, info.Mode, info.Namespace)
	return nil
}

func serviceRunning() (bool, error) {
	info, err := serviceInfoRequest()
	return err == nil && info.Status == "running", err
}

func serviceInfoRequest() (serviceInfo, error) {
	resp, err := controlRequest(http.MethodGet, "/v1/lifecycle/status", nil)
	if err != nil {
		return serviceInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return serviceInfo{}, fmt.Errorf("unexpected lifecycle status: %s", resp.Status)
	}
	var info serviceInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return serviceInfo{}, err
	}
	return info, nil
}
