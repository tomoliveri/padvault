.PHONY: build test integration app run lint format clean

build:            ## Debug build
	swift build

# Tests build in a fresh scratch dir: with only the Command Line Tools,
# incremental test builds lose the swift-testing macro plugin.
TEST_SCRATCH := .build/tests

test:             ## Unit tests (no RAM disks)
	rm -rf $(TEST_SCRATCH) && swift test --scratch-path $(TEST_SCRATCH)

integration:      ## Full lifecycle tests: mounts and ejects small RAM disks
	rm -rf $(TEST_SCRATCH) && PADVAULT_INTEGRATION=1 swift test --scratch-path $(TEST_SCRATCH)

app:              ## build/PadVault.app (release, ad-hoc signed)
	scripts/build-app.sh

run: app          ## Build and open the app
	open build/PadVault.app

lint:             ## swift-format (bundled with the Swift 6 toolchain)
	swift format lint --strict --recursive Sources Tests Package.swift

format:           ## Apply swift-format in place
	swift format format --in-place --recursive Sources Tests Package.swift

clean:
	rm -rf .build build
