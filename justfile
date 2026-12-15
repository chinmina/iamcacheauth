# justfile
default: tests

# Run unit tests (used by library-release.yml)
tests:
    go test -race ./...
