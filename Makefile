# Every target runs in Docker. Nothing is installed on the host.
GO_IMAGE   := golang:1.27-alpine
LINT_IMAGE := golangci/golangci-lint:v2.16.0
RUN        := docker run --rm -v "$(CURDIR)":/src -v pqscope-gomod:/go/pkg/mod -w /src

.PHONY: ci test lint fmt image

ci: lint test

test:
	$(RUN) $(GO_IMAGE) sh -c 'go vet ./... && go test ./...'

lint:
	$(RUN) $(LINT_IMAGE) golangci-lint run ./...

fmt:
	$(RUN) $(LINT_IMAGE) golangci-lint fmt ./...

image:
	docker build -t pqscope .
