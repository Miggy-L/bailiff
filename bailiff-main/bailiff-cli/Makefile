BINARY     := bailiff
BUILD_TAGS := ORT
CGO_LDFLAGS := -L$(HOME)/.bailiff/lib
# Pin the FIPS 140-3 validated Go Cryptographic Module (CMVP cert #5247), so
# the audit hash chain and bailiff's own TLS run in validated crypto — see
# docs/FIPS.md. Pinned to the certified v1.0.0, not "latest", so the cert
# number an assessor cites stays true of the binary.
GOFIPS140  := v1.0.0

.PHONY: build clean test install hub

build:
	CGO_LDFLAGS="$(CGO_LDFLAGS)" GOFIPS140="$(GOFIPS140)" go build -tags $(BUILD_TAGS) -o $(BINARY) .

# the hub server is pure Go (no ORT/CGO — it must deploy as a lone container)
# but carries the same validated crypto module: it re-verifies audit chains
hub:
	GOFIPS140="$(GOFIPS140)" CGO_ENABLED=0 go build -o bailiff-hub ./hubserver

test:
	CGO_LDFLAGS="$(CGO_LDFLAGS)" GOFIPS140="$(GOFIPS140)" go test -tags $(BUILD_TAGS) ./...

install:
	CGO_LDFLAGS="$(CGO_LDFLAGS)" GOFIPS140="$(GOFIPS140)" go install -tags $(BUILD_TAGS) .

clean:
	rm -f $(BINARY) bailiff-hub
