.PHONY: test test-core test-cli app run dist clean
test: test-core test-cli
test-core: ; cd Core && swift test
test-cli: ; python3 cli/test_berth.py
app: ; xcodegen generate -q && xcodebuild -project Berth.xcodeproj -scheme Berth -configuration Release -derivedDataPath build -destination 'platform=macOS' build | grep -E 'error|warning: |BUILD'
run: app ; open build/Build/Products/Release/Berth.app
dist: ; python3 scripts/bundle_cli.py
clean: ; rm -rf build dist Core/.build Berth.xcodeproj
