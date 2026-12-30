# DockerScope

<p align="center"><img src="assets/dockerscope.svg" width="100%" alt="DockerScope banner"></p>

A zero-dependency static Dockerfile linter covering **21 rules** for security, image size, and build reliability.

DockerScope reads Dockerfiles as plain text. It never invokes Docker, builds images, pulls layers, or executes instructions. Python 3.9+ is required; no `pip install` needed.

## Quick start

```bash
python3 dockerscope.py
python3 dockerscope.py Dockerfile
python3 dockerscope.py ./services
```

Read from standard input:

```bash
cat Dockerfile | python3 dockerscope.py -
```

## CLI options

| Flag | Default | Description |
| --- | --- | --- |
| `-f`, `--format` | `text` | Output format: `text`, `json`, or `github`. |
| `-i`, `--ignore RULE` | none | Skip comma-separated rule IDs (repeatable). |
| `--fail-on` | `warning` | Lowest severity that exits with `1`: `info`, `warning`, `error`, or `never`. |
| `--no-color` | off | Disable ANSI color output. |
| `--list-rules` | — | Print all rules and exit. |
| `-V`, `--version` | — | Print version (`1.0.0`) and exit. |

Exit codes: `0` means no findings met `--fail-on`, `1` means findings met `--fail-on`, and `2` means an invalid path or no Dockerfiles were found.

## Ignoring rules

Suppress a known exception on the next instruction:

```dockerfile
# dockerscope-ignore: DS001, DS015
FROM internal-build-image
```

Or ignore rules for a single run:

```bash
python3 dockerscope.py Dockerfile --ignore DS001,DS015
```

## GitHub Actions

```yaml
name: Lint Dockerfiles
on: [push, pull_request]

jobs:
  dockerscope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run DockerScope
        run: python3 dockerscope.py . --format github --fail-on warning
```

## Rules

| ID | Severity | Check |
| --- | --- | --- |
| `DS000` | error | Syntax problem (missing `FROM`, empty file, or unknown instruction) |
| `DS001` | warning | Base image is untagged or uses `:latest` |
| `DS002` | warning | Container runs as `root` (missing `USER` or final `USER root`/`0`) |
| `DS003` | warning | `apt-get install` without `--no-install-recommends` |
| `DS004` | error | `apt-get install` without `-y` |
| `DS005` | warning | `apt` package lists (`/var/lib/apt/lists`) not cleaned up |
| `DS006` | warning | `apt-get update` in its own `RUN` layer |
| `DS007` | warning | `cd` used inside `RUN` instead of `WORKDIR` |
| `DS008` | info | `ADD` used for plain local files where `COPY` suffices |
| `DS009` | warning | `WORKDIR` is not an absolute path |
| `DS010` | warning | `pip install` without `--no-cache-dir` |
| `DS011` | warning | Remote script (`curl`/`wget`) piped straight into a shell |
| `DS012` | warning | Multiple `CMD` or `ENTRYPOINT` instructions in one stage |
| `DS013` | error / warning | Possible secret baked into `ENV` (error) or `ARG` (warning) |
| `DS014` | warning | SSH port `22` exposed |
| `DS015` | info | No `HEALTHCHECK` in final stage |
| `DS016` | warning | `sudo` used during build |
| `DS017` | info | Shell-form `CMD` or `ENTRYPOINT` instead of exec form |
| `DS018` | info | `MAINTAINER` is deprecated |
| `DS019` | warning | `apk add` without `--no-cache` |
| `DS020` | warning | `chmod 777` or `a+rwx` makes files world-writable |

## Scope and limitations

Static linting is heuristic. It cannot resolve build arguments, inspect image contents, prove whether a flagged variable holds a real secret, or judge whether a `HEALTHCHECK` fits a given workload. Treat findings alongside image scanning and runtime security review.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile dockerscope.py
```

## Contributing & Security

- Contributions and false-positive reports: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Security reports: see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
