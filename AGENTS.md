# AGENTS.md

## Commands

- Setup: `uv sync && uv run pre-commit install`
- All checks: `uv run pre-commit run --all-files && uv run pytest`
- Single tools: `uv run ruff format .`, `uv run ruff check .`, `uv run ty check`, `uv run ast-grep scan`,
  `uv run ast-grep test --skip-snapshot-tests`, `uv run pytest`

Use `uv add` / `uv add --dev` for dependencies; never `pip install`. Run everything through `uv run`.
Every change must pass all of the above before it is done.

## Layout

- `src/ida_magic/`: the package, one module. `tests/`: pytest tests.
- `tests/fixtures/`: two tiny ELF programs with their C sources. Rebuild them with `tests/fixtures/build.sh`.
  The `binaries` fixture in `tests/conftest.py` hands tests writable copies.
- Tests marked `ida` need a configured IDA installation and are deselected by default. Run them with
  `uv run pytest -m ida`. Keep IDA inputs small: `open_db` waits for autoanalysis.
- Keep this repo generic: no dependency on, or demo of, any particular analysis plugin.
- `.ast-grep/rules/`: structural lints for invariants ruff and ty cannot express; each new rule gets a
  test in `.ast-grep/rule-tests/`.

## Python style

Ruff (format + lint), ty and ast-grep enforce what they can. The rest:

### Types

- Use the type system instead of defensive code: no `hasattr` / `isinstance` guards, `assert isinstance`,
  or `is not None` chains that only exist because a type is too loose. Tighten the type.
- Annotate every function, parameters and return, including tests, fixtures and scripts. Parameterize
  containers: no bare `dict`, `list`, etc.
- Parameters take the most general abstract type that works (`Iterable`, `Sequence`, `Mapping`,
  `AbstractSet`, from `collections.abc`); returns are concrete (`list`, `dict`, `set`, `tuple`).
- No `Any` unless unavoidable, with a comment saying why.
- `X | None`, not `Optional[X]`. Name complex types with `type` aliases. `Final` for module constants,
  `ClassVar` for class state, `@overload` when the return type depends on input type, `Never` for
  functions that always raise.
- Prefer `Protocol` over ABC inheritance when only a few methods are needed.
- Prefer exhaustive `match` over a wildcard `_` on enums, so the type checker errors on new variants.
- Fix type errors rather than suppressing them. A necessary suppression names the rule
  (`# ty: ignore[rule-name]`) and has a comment saying why it is safe.

### Data

- Dataclasses (or Pydantic models if available) over plain dicts for structured data, unless a dict is
  the technically better fit. `NamedTuple` over plain tuples for multi-field returns. `TypedDict` only
  where an API requires dict-shaped records.
- Validate external data (JSON, env, CLI input) at the boundary and pass typed values internally.
  Isolate untyped third-party interfaces in small adapters that narrow their outputs.

### General

- Single quotes (ruff format enforces this).
- Keep functions small and focused; prefer clear names over comments. Comments explain why, not what.
- Don't add speculative abstractions, options or error handling for cases that cannot happen.
- Tests cover behavior, not implementation details. Add a test with every bug fix.
