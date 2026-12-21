.PHONY: web-install web-build build test e2e run tv clean

BIN := bin/lanlens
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
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/lanlens

test:
	go test -race -v ./...
	cd web && npm test

e2e: build
	cd web && npm run e2e

run: build
	./$(BIN)

tv: build
	./$(BIN) --open-tv

clean:
	rm -rf bin web/dist web/test-results web/playwright-report
	rm -rf $(DIST_DST)/*
	touch $(DIST_DST)/.gitkeep
