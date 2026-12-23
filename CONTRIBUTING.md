# Contributing

## Before you start

- For a bug, open an issue with the version, the operating system and the
  steps that reproduce it.
- For a larger change, open an issue first, so that we can agree on the
  design before you write the code.
- For a security problem, do not open an issue. See [SECURITY.md](SECURITY.md).

## Build

The tools and the build commands are in
[docs/development.md](docs/development.md).

## Checks

CI runs these checks on each pull request. Run the ones for your change
before you push.

Go (all systems):

```sh
go build ./...
go vet ./...
go test ./...
go test -race ./internal/local/...
```

Go code in `internal/local/` must have `gofumpt` format and pass `golangci-lint`.

Desktop app, in `app/`:

```sh
npm ci --ignore-scripts
npm run build
```

Desktop app shell, in `app/src-tauri/`:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

macOS app, in `greywall/darwin/`:

```sh
just compile
just test-swift
```

## Pull requests

- One subject for each pull request.
- Add a test for a fix or for new behavior.
- Say what you tested, and on which operating system.
- Do not put secrets, real captured traffic or personal data in code,
  tests or samples.

## License

Your contribution is under the license of this project, the
[Apache License 2.0](LICENSE). The BPF programs have a dual license; see
[NOTICE](NOTICE).
