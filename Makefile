# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 sematicon AG

# Makefile - Linux and macOS entry point for the project's build tasks.
# On Windows use make.bat (same tasks, no MinGW needed).
#
#   make help    list all tasks
#   make test    format check, go vet, all tests (-race), 100% coverage gate
#   make prod    test, then build release binaries for Windows, Linux, macOS
#
# All logic lives in tools/make (Go), so every platform behaves the same.
# Variables: VERSION=v1.2.3  COVER_MIN=100  TARGETS=linux/amd64,darwin/arm64

GO ?= go
TASKS := help test e2e prod release sign build run cover fmt clean

.DEFAULT_GOAL := help
.PHONY: $(TASKS)

$(TASKS):
	@$(GO) run ./tools/make $@
