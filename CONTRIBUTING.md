# Contributing to DockerScope

Thanks for contributing. DockerScope aims to stay small, readable, and dependency-free (Python 3.9+ standard library only).

## Reporting bugs or false positives

Open an issue with:
- A minimal Dockerfile snippet that triggers the problem
- The rule ID (e.g. `DS013`) and current output
- Expected behavior

## Proposing a new rule

Before opening a pull request for a new rule:
1. Check whether an existing rule (`DS000`–`DS020`) already covers it via `python3 dockerscope.py --list-rules`.
2. Describe what real-world issue the rule catches and any known false-positive cases.
3. Keep the check pure text/static (no Docker daemon calls, network access, or external packages).

## Local checks

Run the test suite and syntax check before opening a PR:

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile dockerscope.py
```

## Pull request checklist

- Keep changes focused on a single fix or rule.
- Add or update unit tests in `tests/test_dockerscope.py`.
- Update the rules table in `README.md` if you add, remove, or change a rule.
- Do not add third-party runtime dependencies.
