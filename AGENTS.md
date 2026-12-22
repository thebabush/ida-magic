# AGENTS.md

## Commands

- Setup: `uv sync --locked && uv run pre-commit install`
- All checks: `uv run pre-commit run --all-files && uv run pytest`
- Single tools: `uv run ruff format .`, `uv run ruff check .`, `uv run ty check`, `uv run ast-grep scan`,
  `uv run ast-grep test --skip-snapshot-tests`, `uv run pytest`
- With IDA configured: `uv run pytest -m ida` and `uv run examples/build.py`

Use `uv add` or `uv add --dev` for dependencies, never `pip install`. Run everything through `uv run`.
Every change must pass the checks above before it is done.

## Layout

- `src/ida_magic/`: the package, one module.
- `tests/test_magic.py`: unit tests against a real IPython shell with ida-nexus mocked. No IDA needed.
- `tests/test_notebook.py`: marked `ida`. Runs a Jupyter kernel against two real databases.
- `tests/fixtures/`: two tiny ELF programs with their C sources. Rebuild them with `tests/fixtures/build.sh`.
  The `binaries` fixture in `tests/conftest.py` hands tests writable copies.
- `examples/`: an executed notebook and its HTML page. `examples/build.py` regenerates both.
- `.ast-grep/rules/`: structural lints ruff and ty cannot express. Each rule has a test in
  `.ast-grep/rule-tests/`.

## Project rules

- Keep this repo generic. No dependency on, or demo of, any particular analysis plugin.
- Keep IDA inputs small. `open_db` waits for autoanalysis, and a large binary can take minutes.
- A change to the cell magic's behavior needs a unit test, and an `ida` test if it touches real sessions.
- After changing what the example shows, rerun `examples/build.py` and commit the notebook and page together.

## Python style

Ruff, ty and ast-grep enforce what they can. The rest:

- Annotate every function, including tests and fixtures. Parameterize containers: `dict[str, int]`, not `dict`.
- Tighten a type instead of adding `isinstance` or `is not None` guards around a loose one.
- `X | None`, not `Optional[X]`. `Final` for module constants.
- ida-nexus returns untyped JSON. Narrow it where it enters the module and pass typed values on.
- Fix type errors rather than suppressing them. A necessary suppression names the rule
  (`# ty: ignore[rule-name]`) and says why it is safe.
- Single quotes. Small functions. Comments explain why, not what.
- Prose in docs and comments uses short plain sentences, with no semicolons.
- Tests cover behavior, not implementation details. Add a test with every bug fix.
