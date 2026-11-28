VERSION ?= 0.3.0-collector+mulder
LDFLAGS := -s -w -X ircollect/internal/model.Version=$(VERSION)
TARGETS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64

.PHONY: all test clean checksums

all: test
	@mkdir -p dist
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ircollect-$$os-$$arch$$ext . || exit 1; \
	done
	@$(MAKE) checksums

checksums:
	@cd dist && shasum -a 256 ircollect-* > SHA256SUMS && cat SHA256SUMS

test:
	go vet ./...
	go test ./...

clean:
	rm -rf dist
