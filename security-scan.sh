#!/usr/bin/env sh
set -eu

go mod verify
go list -m all
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
