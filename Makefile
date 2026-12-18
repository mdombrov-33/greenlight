## run: run the API with settings from the environment or .env
.PHONY: run
run:
	go run ./cmd/api

## test: run unit tests and Go's built-in vet checks
.PHONY: test
test:
	go test ./...

## audit: check formatting, vet, and test all packages
.PHONY: audit
audit:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	go vet ./...
	go test ./...

## build: build a local binary; override VERSION to set the reported version
VERSION ?= 1.0.0
.PHONY: build
build:
	go build -ldflags='-s -X main.version=$(VERSION)' -o ./bin/api ./cmd/api

## db/migrations/up: apply migrations using GREENLIGHT_DB_DSN
.PHONY: db/migrations/up
db/migrations/up:
	test -n "$(GREENLIGHT_DB_DSN)"
	migrate -path ./migrations -database "$(GREENLIGHT_DB_DSN)" up
