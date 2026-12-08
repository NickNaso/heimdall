# Build/run in Linux (WSL2 o VM). Richiede: clang, llvm, libbpf-dev, bpftool, Go >= 1.24.
# Su WSL /usr/sbin/bpftool è un wrapper che rifiuta i kernel Microsoft: preferisci il binario reale.
BPFTOOL ?= $(shell ls /usr/lib/linux-tools/*/bpftool 2>/dev/null | sort -V | tail -n1 || true)
ifeq ($(BPFTOOL),)
BPFTOOL := $(shell command -v bpftool 2>/dev/null)
endif
BIN     := bin/heimdall

.PHONY: all vmlinux generate build run check-env clean

all: build

check-env:
	@uname -r
	@test -r /sys/kernel/btf/vmlinux && echo "BTF: ok" || (echo "BTF: MANCANTE (/sys/kernel/btf/vmlinux)"; exit 1)
	@clang --version | head -n1
	@test -n "$(BPFTOOL)" && echo "bpftool: $(BPFTOOL)" || (echo "bpftool: MANCANTE"; exit 1)
	@test -r /usr/include/bpf/bpf_helpers.h && echo "libbpf headers: ok" || (echo "libbpf-dev: MANCANTE"; exit 1)
	@go version

bpf/vmlinux.h:
	@test -n "$(BPFTOOL)" || { echo "bpftool non trovato"; exit 1; }
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp || { rm -f $@.tmp; exit 1; }
	mv $@.tmp $@

vmlinux: bpf/vmlinux.h

generate: bpf/vmlinux.h
	go generate ./internal/probe/...

build: generate
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o $(BIN) ./cmd/heimdall
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/heimdall-explain ./cmd/heimdall-explain

run: build
	sudo ./$(BIN)

clean:
	rm -f $(BIN) bin/heimdall-explain internal/probe/*_bpfel.go internal/probe/*_bpfel.o
