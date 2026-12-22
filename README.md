# ida-magic

Run Python in IDA from Jupyter or IPython. Start a cell with `%%ida` to
send it to an [ida-nexus](https://github.com/HexRaysSA/ida-nexus) database.
The cell can use IDAPython and the IDA Domain `db` object. Ordinary cells keep
running in the notebook kernel.

## Install

Use Python 3.12 or newer and a working ida-nexus setup. Opening a binary locally
requires IDA Pro with IDALib configured. Install the extension in the environment
your notebook kernel uses.

```sh
uv pip install git+https://github.com/thebabush/ida-magic.git
```

## Run your first cells

Open a binary in a writable directory. `open_db` waits for autoanalysis, returns
an ida-nexus `DatabaseHandle` and registers the magic.

```python
from ida_magic import open_db

first = open_db('first_binary')
```

Use a new cell to inspect the first few functions. With one database open, you can
leave out the filename.

```python
%%ida
from itertools import islice

functions = list(islice(db.functions.get_all(), 5))
print(hex(db.base_address))
[(hex(f.start_ea), db.functions.get_name(f)) for f in functions]
```

IDA keeps variables between cells on the same connection. The next cell can use
`functions`, including the IDA objects in it.

```python
%%ida
for f in functions:
    print(hex(f.start_ea - db.base_address), db.functions.get_name(f))
```

The notebook shows standard output, standard error and the last expression's
value. Return values cross ida-nexus as JSON. If the code raises, the cell
fails with the remote traceback and shows anything printed before the error.

## Work with two databases

Open the second file in an ordinary Python cell.

```python
second = open_db('second_binary')
```

Select a database by binary name, IDB name or path. The whole line after
`%%ida` is the selector, so paths with spaces work without quotes. If names
collide, use an absolute path. An ambiguous cell fails before any code runs.

```python
%%ida first_binary
len(functions)
```

```python
%%ida second_binary
import ida_nalt
ida_nalt.get_root_filename()
```

Each database has a separate Python namespace. Reopening the same live IDB
through `open_db` reuses its handle. If you also call `execute_python` directly
on that handle, pass `persist_globals=True` to preserve the notebook's variables.

## Attach to an existing session

If a database is already running under ida-nexus, load the extension in one
cell and select the database in the next. The magic only attaches to live
databases. Use `open_db` to start a new one.

```python
%load_ext ida_magic
```

```python
%%ida first_binary.i64
hex(db.base_address)
```

For custom import settings, pass `options=DatabaseOpenOptions(...)` from
`ida_nexus` to `open_db`. The magic needs a persistent lease. Calls to IDA
can change the database, so review notebooks before running them.

## Close a session

Use `first.close(wait_for_database=True)` to release one handle. To release
all handles opened or attached by the extension, run an ordinary cell.

```python
from ida_magic import close_all

close_all()
```

`%unload_ext ida_magic` also releases these handles and removes the cell magic.
Other clients keep their own connections.

## Develop

```sh
uv sync --locked
uv run pre-commit install
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run ast-grep scan
uv run ast-grep test --skip-snapshot-tests
uv run pytest
uv run pytest -m ida
```

Only the last command requires IDA. It starts a Jupyter kernel and opens the two
small ELF programs from `tests/fixtures` in separate workers. Neither is executed.
Rebuild them from their C sources with `tests/fixtures/build.sh`.

## Release

Set the version with `uv version <new>`, commit, then publish a GitHub release
tagged `v<new>`. The release workflow builds the package and uploads it to PyPI
through a trusted publisher bound to the `pypi` environment.

## License

MIT. See [LICENSE](LICENSE).
