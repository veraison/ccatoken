.DEFAULT_GOAL := test

export GO111MODULE := on
export SHELL := /bin/bash

GO_SRCS = $(wildcard ./*.go encoding/*.go platform/*.go realm/*.go)

include mk/cover.mk
include mk/lint.mk

GOTESTFLAGS ?=

.PHONY: test
test:
	go test -race $(GOTESTFLAGS) ./...

presubmit:
	@echo
	@echo ">>> Check that the reported coverage figures are above threshold"
	@echo
	$(MAKE) test-cover
	@echo
	@echo ">>> Fix any lint error"
	@echo
	$(MAKE) lint

.PHONY: licenses
licenses: ; @./scripts/licenses.sh

.PHONY: help
help:
	@echo "Available targets:"
	@echo "  * test:       run unit tests"
	@echo "  * test-cover: run unit tests and measure coverage"
	@echo "  * lint:       lint sources using default configuration"
	@echo "  * lint-extra: lint sources using default configuration and some extra checkers"
	@echo "  * presubmit:  check you are ready to push your local branch to remote"
	@echo "  * help:       print this menu"
