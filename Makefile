.PHONY: help apk install dev linux web-install web-build build test e2e app-test app-apk app-linux run tv clean

BIN := bin/hearth
DIST_SRC := web/dist
DIST_DST := internal/server/dist

help:
	@echo "Available targets:"
	@echo "  help        Show this help message"
	@echo "  apk         Build release APK and copy to dist/hearth.apk"
	@echo "  install     Build (unless SKIP_BUILD=1 and dist/hearth.apk exists) and install APK via adb"
	@echo "  dev         Run the Flutter app"
	@echo "  linux       Build the Flutter Linux release binary"
	@echo "  app-apk     Alias for apk"
	@echo "  app-linux   Alias for linux"
	@echo "  app-test    Analyze and test the Flutter app"
	@echo "  web-install Install web dependencies"
	@echo "  web-build   Build web frontend and copy into server dist"
	@echo "  build       Build web frontend and Go server binary"
	@echo "  test        Run Go and web tests"
	@echo "  e2e         Build and run web e2e tests"
	@echo "  run         Build and run the server"
	@echo "  tv          Build and run the server with --open-tv"
	@echo "  clean       Remove build artifacts and dist/"

apk:
ifneq ($(IN_NIX_SHELL),)
	cd app && flutter pub get && flutter build apk --release
	mkdir -p dist
	cp app/build/app/outputs/flutter-apk/app-release.apk dist/hearth.apk
	ls -lh dist/hearth.apk
else
	nix run .#apk
endif

install:
ifneq ($(IN_NIX_SHELL),)
	@if [ "$${SKIP_BUILD:-}" != "1" ] || [ ! -f dist/hearth.apk ]; then \
		$(MAKE) apk; \
	fi
	adb install -r dist/hearth.apk
else
	nix run .#install
endif

dev:
ifneq ($(IN_NIX_SHELL),)
	cd app && flutter run
else
	nix run .#dev
endif

linux:
ifneq ($(IN_NIX_SHELL),)
	cd app && flutter pub get && flutter build linux --release
else
	nix run .#linux
endif

web-install:
	cd web && npm install

web-build:
	cd web && npm run build
	rm -rf $(DIST_DST)/*
	touch $(DIST_DST)/.gitkeep
	cp -r $(DIST_SRC)/* $(DIST_DST)/

build: web-build
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/hearth

test:
	go test -race -v ./...
	cd web && npm test

e2e: build
	cd web && npm run e2e

app-test:
ifneq ($(IN_NIX_SHELL),)
	cd app && flutter pub get && flutter analyze && flutter test
else
	nix run .#test
endif

app-apk: apk

app-linux: linux

run: build
	./$(BIN)

tv: build
	./$(BIN) --open-tv

clean:
	rm -rf bin dist web/dist web/test-results web/playwright-report app/build
	rm -rf $(DIST_DST)/*
	touch $(DIST_DST)/.gitkeep
