# ollupi-sandbox-linux

Standalone Go runner for executing file operations and sandboxed commands inside a single Linux task directory. It speaks Ollupi's workspace HTTP/WebSocket protocol and has no dependency on the main Ollupi repository.

Default builds apply [Landlock](https://docs.kernel.org/userspace-api/landlock.html) (ABI 3+) and [seccomp-bpf](https://docs.kernel.org/userspace-api/seccomp_filter.html) to every command subprocess, verifying policy enforcement at startup before serving requests.

## Requirements

- **Go 1.26+**
- **Linux `amd64` or `arm64`** with `/proc` mounted, **Landlock ABI 3+**, and permission to install seccomp filters

## Build & test

```sh
CGO_ENABLED=0 go build -o ollupi-sandbox-linux .
CGO_ENABLED=0 go test -v ./...
```

On macOS, cross-compile and run the test suite inside a disposable container matching the Docker host architecture:

```sh
mkdir -p build
arch=$(docker version -f '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o build/ollupi-sandbox-linux .
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o build/runner.test
docker run --rm --network=none --pids-limit=128 --memory=384m --user=12345:12345 \
  -v "$PWD/build:/runner:ro" python:3.12-slim /runner/runner.test -test.v
```

## Quick local run

Run as an unprivileged user against a disposable directory containing no secrets:

```sh
work=$(mktemp -d)
export OLLUPI_SANDBOX_TOKEN=$(openssl rand -hex 32)
./ollupi-sandbox-linux -root "$work" -port 59192 &
runner=$!
trap 'kill "$runner" 2>/dev/null || true' EXIT

url=http://127.0.0.1:59192
curl --retry 5 --retry-connrefused -fsS -H "Authorization: Bearer $OLLUPI_SANDBOX_TOKEN" "$url/health"
curl -fsS -H "Authorization: Bearer $OLLUPI_SANDBOX_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"User":"eval","ID":"one","Command":{"Program":"sh","Args":["-c","echo ok > result; cat result"],"Timeout":5000000000}}' \
  "$url/v1/workspaces/run"
```

- Listens on `127.0.0.1` (ephemeral port by default) and prints the URL to stdout.
- Requires `OLLUPI_SANDBOX_TOKEN` (64 lowercase hex characters) as `Authorization: Bearer <token>` on every route.
- The first workspace request binds `User` and `ID`; subsequent requests must match.
- `close` ends the client session without deleting task files.
- With `-supervised`, closing stdin cleanly shuts down the runner and cancels active commands.

## Ollupi Eval integration

In the Ollupi engine repository:

```sh
export OLLUPI_SANDBOX_LINUX_SRC=/absolute/path/to/ollupi-sandbox-linux
ARCHES=arm64 sh eval/build.sh
```

Standalone Linux Eval looks for `ollupi-sandbox-linux` alongside the agent binary, or at `OLLUPI_LINUX_SANDBOX_BIN`.

### Trusted ephemeral container profile (`harbor`)

Only when running Ollupi Eval with `OLLUPI_EVAL_PROFILE=container`, a build with the `harbor` tag enables `-harbor-container`:

- Requires `-supervised`, a Docker container marker, and no Docker socket.
- Commands run directly under container isolation (network access, system directory writes, and background services permitted until grading).
- File APIs remain scoped to the task directory via `os.Root`.
- Use only for trusted tasks and disposable containers with temporary credentials.

Test the `harbor` profile with `go test -tags harbor -c -o build/runner.test` in a disposable container.

## Security & runtime boundaries

- **File API**: Uses Go [`os.Root`](https://pkg.go.dev/os#Root) confined to the task directory; writes go through temp file + rename.
- **Default command sandbox**: Read/exec access to `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, dynamic linker cache, timezone data, randomness sources, and `/dev/null`. Clean environment with `HOME` and `TMPDIR` pointed at the task directory. Network sockets, privilege escalation, mounts, new namespaces, and process-group escapes are denied.
- **Supported endpoints** (`/v1/workspaces/*`): `open`, `close`, `stat`, `readDir`, `openFile`, `writeFile`, `directory`, `canonical`, `check`, `checkRead`, `checkWrite`, `makeDir`, `folder`, `same`, `move`, `trash` (moves to `.trash`), `executable`, `run`, and WebSocket `start`. No interactive PTY, full-access commands, or remote git clones.
- **Limits**: Up to 16 concurrent workspace requests, 16 MiB request body limit, 30-minute default/max timeout (nanoseconds), 1 MiB stdout and 1 MiB stderr caps (head/tail preserved with truncation marker). Process groups are killed on exit or cancellation.
- **Host requirement**: Always run inside a dedicated container or VM with CPU, memory, PID, and disk limits. Do not expose shared hosts or multi-tenant data directly to this runner.

## License

Ollupi's Linux runner code uses the [MIT License](LICENSE). The Go runtime and dependencies retain their own licenses. Include [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) with binary distributions and update it when the linked dependencies change.
