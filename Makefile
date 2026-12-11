.PHONY: generate build test clean

# Recompiles bpf/*.c into Go bindings (needs clang + libbpf-dev).
generate:
	go generate ./...

build:
	mkdir -p bin
	go build -o bin/ ./cmd/...

# Loading eBPF programs needs root; tests skip themselves otherwise.
test:
	go vet ./...
	sudo -E env "PATH=$$PATH" go test ./...

clean:
	rm -rf bin
