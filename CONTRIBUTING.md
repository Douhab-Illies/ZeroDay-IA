# Contributing

Thanks for your interest in ZeroDay-AI. Bug reports, questions and pull requests are welcome.

## Development setup

```bash
git clone https://github.com/Douhab-Illies/ZeroDay-IA.git
cd ZeroDay-IA
make setup        # virtual environment, pinned dependencies, editable install with dev tools
make test         # pytest, synthetic data only, about 10 seconds
make lint         # ruff
```

The tests do not need the datasets. To reproduce the results, see the
[installation section](README.md#installation) of the README.

## Pull requests

- Open an issue first for a large change, so that we can agree on the approach.
- Keep each pull request focused on one change, with tests for new behavior.
- `make test` and `make lint` must pass; CI runs them under Python 3.10 and 3.12.
- If a change affects the results, rerun the relevant evaluation and update `docs/results.md`
  and the figures (`make figures`).
- Add a line to the `Unreleased` section of `CHANGELOG.md`.

## Style

- Code, comments, documentation and commit messages are in English.
- Line length 120, rules enforced by ruff (configuration in `pyproject.toml`).
- Commit messages: short imperative summary (`Add ...`, `Fix ...`), details in the body if needed.

## Evaluation rules

Results are only comparable if the protocol stays the same: the threshold is set on benign
traffic only, and no information about the held-out family (or the target network's labels) is
used for training or tuning. See [docs/methodology.md](docs/methodology.md).
