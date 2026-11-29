VERSION ?= 0.4.1-collector+mulder
LDFLAGS := -s -w -X ircollect/internal/model.Version=$(VERSION)
TARGETS := windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/arm64 darwin/amd64
GO120 ?= $(HOME)/go/bin/go1.20.14

.PHONY: install kit kits binaries test test-legacy vet-windows licenses check clean

install:          ## build, test and install the kit for this machine, then open the GUI
	./install.sh

kit:              ## field kit for this machine only
	./install.sh --no-launch

kits:             ## every field kit (all OSes, legacy Windows included)
	./install.sh --all-kits --no-launch

binaries: test    ## bare binaries without tools or rules
	@mkdir -p dist
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ircollect-$$os-$$arch$$ext . || exit 1; \
	done

test:
	go vet ./...
	go test ./...

test-legacy:      ## the Windows 7 build's code paths, with Go 1.20
	GOTOOLCHAIN=local $(GO120) vet -modfile=go.legacy.mod -tags legacy ./...
	GOTOOLCHAIN=local $(GO120) test -modfile=go.legacy.mod -tags legacy ./...

vet-windows:
	GOOS=windows go vet ./...

licenses:
	scripts/check-licenses.sh

check: test vet-windows licenses

clean:
	rm -rf dist
