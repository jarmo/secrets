#!/bin/bash

set -o pipefail
go test -mod=vendor -v ./...
