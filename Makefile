PREFIX ?= ${GOPATH}

all: test

vendor:
	go mod tidy
	go mod vendor

vet: vendor
	go vet -mod=vendor ./...

test: vet
	script/run_tests.sh

race: vendor
	go test -mod=vendor -race ./...

vulncheck: vendor
	GOFLAGS=-mod=mod go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

release: all race vulncheck

.PHONY: release vet race vulncheck all test vendor
