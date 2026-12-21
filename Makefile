.PHONY: web-install web-build build test e2e app-test app-apk app-linux run tv clean

BIN := bin/hearth
DIST_SRC := web/dist
DIST_DST := internal/server/dist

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
	cd app && flutter analyze && flutter test

app-apk:
	cd app && flutter build apk --release

app-linux:
	cd app && flutter build linux --release

run: build
	./$(BIN)

tv: build
	./$(BIN) --open-tv

clean:
	rm -rf bin web/dist web/test-results web/playwright-report app/build
	rm -rf $(DIST_DST)/*
	touch $(DIST_DST)/.gitkeep
