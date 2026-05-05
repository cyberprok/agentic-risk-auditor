# Contributing

Please keep the core safety principles:

- no execution of target repository code
- no dependency installation from target repositories
- no network calls in the scanner engine
- no API keys required
- static analysis only

Before submitting a PR:

```bash
python -m pip install -e ".[dev]"
pytest -q
```
