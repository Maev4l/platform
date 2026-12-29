# Build settings for AWS Lambda (ARM64)
GOOS := linux
GOARCH := arm64
LDFLAGS := -s -w

.PHONY: build

# Output directory
BIN_DIR := bin

# Package directory
PACKAGE_DIR := dist

# Build handlers for Lambda. Each zip needs its binary named bootstrap, so the
# approval function has a folder of its own.
build:
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/bootstrap ./cmd
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/approval/bootstrap ./cmd/approval

package: build
	mkdir -p $(PACKAGE_DIR)
	cd $(BIN_DIR) && zip ../$(PACKAGE_DIR)/idp.zip bootstrap
	cd $(BIN_DIR)/approval && zip ../../$(PACKAGE_DIR)/idp-approval.zip bootstrap

# Lint all Go code
lint:
	golangci-lint run ./...

# Format all Go code
format:
	golangci-lint fmt ./...

clean:
	rm -rf $(BIN_DIR)
