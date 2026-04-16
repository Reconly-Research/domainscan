APP=domainscan

.PHONY: build tidy test

build:
	go build -o bin/$(APP) ./cmd/domainscan

tidy:
	go mod tidy

test:
	go test ./...
