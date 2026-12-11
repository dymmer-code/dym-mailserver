VERSION := $(shell sed -n 's/^version: //p' plugin.yaml)
PLATFORMS := linux/amd64 linux/arm64 freebsd/amd64 freebsd/arm64

test:
	go vet ./...
	go test ./...

# One package of `dym plugin install` for each platform, and their checksums, in dist/.
package:
	for p in $(PLATFORMS); do \
		name=dym-mailserver_$(VERSION)_$$(echo $$p | tr / _); \
		mkdir -p dist/$$name; \
		CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/$$name/dym-mailserver . || exit 1; \
		cp plugin.yaml dist/$$name/; \
		tar -czf dist/$$name.tar.gz -C dist $$name || exit 1; \
	done
	cd dist && shasum -a 256 *_$(VERSION)_*.tar.gz > checksums.txt

.PHONY: test package
