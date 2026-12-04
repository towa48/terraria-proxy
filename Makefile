.PHONY: restore clear build run test

restore:
	go mod download
	go mod verify

clear:
	go clean -cache -testcache
	go clean -modcache

build:
	go build -o terraria-proxy.exe .

run:
	go run .

test:
	go test ./...
