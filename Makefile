.PHONY: build test deploy install-local uninstall-local

DNS_ADDR ?= :53
HTTP_ADDR ?= :8080
DATA_DIR ?= /var/lib/void

build:
	dotnet publish src/Void -c Release -o artifacts/publish
	@# Replace the file instead of overwriting it: macOS kills a signed binary that changes in place.
	rm -f void
	cp artifacts/publish/void void

test:
	dotnet test --solution Void.slnx

deploy:
	@if [ -z "$(HOST)" ]; then \
		echo "Usage: make deploy HOST=user@<mac-mini-ip> [ARCH=arm64|amd64] [DNS_ADDR=:53] [HTTP_ADDR=:8080] [COPY_DB=1]"; \
		exit 1; \
	fi
	./scripts/deploy-macos.sh "$(HOST)" \
		$(if $(ARCH),--arch "$(ARCH)",) \
		--dns-addr "$(DNS_ADDR)" \
		--http-addr "$(HTTP_ADDR)" \
		--data-dir "$(DATA_DIR)" \
		$(if $(filter 1 true yes,$(COPY_DB)),--copy-db,)

install-local: build
	sudo ./scripts/install-macos.sh --binary ./void --dns-addr "$(DNS_ADDR)" --http-addr "$(HTTP_ADDR)" --data-dir "$(DATA_DIR)"

uninstall-local:
	sudo ./scripts/install-macos.sh --uninstall
