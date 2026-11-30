package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const namespaceEnvironment = "LOCALHTTPS_NAMESPACE"

func namespaceName() (string, error) {
	namespace := strings.ToLower(strings.TrimSpace(os.Getenv(namespaceEnvironment)))
	if namespace == "" || namespace == "default" {
		return "default", nil
	}
	if !validNamespace(namespace) {
		return "", errors.New("LOCALHTTPS_NAMESPACE must be a lowercase DNS label")
	}
	return namespace, nil
}

func validNamespace(namespace string) bool {
	if len(namespace) == 0 || len(namespace) > 63 {
		return false
	}
	for i, r := range namespace {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
		if r == '-' && (i == 0 || i == len(namespace)-1) {
			return false
		}
	}
	return true
}

func dataDirectoryFor(configDir, namespace string) string {
	root := filepath.Join(configDir, "localhttps")
	if namespace == "default" {
		return root
	}
	return filepath.Join(root, "namespaces", namespace)
}
