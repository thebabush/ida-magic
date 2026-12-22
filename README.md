# ida-magic

Run Python in IDA from Jupyter or IPython. Start a cell with `%%ida` to
send it to an [ida-nexus](https://github.com/HexRaysSA/ida-nexus) database.
The cell can use IDAPython and the IDA Domain `db` object. Ordinary cells keep
running in the notebook kernel.

## What it looks like

One notebook, two binaries. Each `%%ida` cell names the database it runs in,
and each database keeps its own variables between cells.

<img src="https://raw.githubusercontent.com/thebabush/ida-magic/assets/two-binaries.png" width="760"
     alt="Notebook cells running in two IDA databases, each showing decompiled pseudocode">

This is part of [examples/two-binaries.ipynb](https://github.com/thebabush/ida-magic/blob/main/examples/two-binaries.ipynb), saved
after execution so GitHub shows every output. The same run is rendered as a
single self-contained page in [examples/two-binaries.html](https://github.com/thebabush/ida-magic/blob/main/examples/two-binaries.html).
Download it to read or print it offline.

## Install

Use Python 3.12 or newer and a working ida-nexus setup. Opening a binary locally
requires IDA Pro with IDALib configured.

The extension has to be importable by the kernel that runs your notebook, which
can be a different environment from the one that runs Jupyter itself. To install
into the kernel you are already using, run this in a notebook cell.

```python
%pip install git+https://github.com/thebabush/ida-magic.git
```

From a shell, install into the environment that provides the kernel.

```sh
uv pip install git+https://github.com/thebabush/ida-magic.git
```

To check which environment a kernel uses, run `import sys; sys.executable` in a
cell. If Jupyter does not list that environment, register it once.

```sh
uv pip install ipykernel
python -m ipykernel install --user --name ida --display-name 'Python (IDA)'
```

To try it without installing anything permanently, let uv build a throwaway
environment with JupyterLab and the extension.

```sh
uv run --with jupyterlab --with git+https://github.com/thebabush/ida-magic.git jupyter lab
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

## Show pseudocode and microcode

End a cell with a decompiled function or its microcode to see it in IDA's colors.

```python
%%ida
db.functions.get_pseudocode(functions[0])
```

This works for IDA Domain pseudocode and microcode objects, and for the Hex-Rays
`cfunc_t`, `mba_t`, `mblock_t` and `minsn_t` behind them. The cell returns a
`Listing`. Jupyter renders it as colored HTML, a terminal shows plain text, and
`str()` gives that text to your own code. The palette is fixed and approximates the
default IDA theme, with a dark variant for dark notebooks. Each span carries its
IDA color code as a CSS class, such as `c32` for keywords, so you can restyle it.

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

To refresh the example after changing the extension, run `uv run examples/build.py`.
It needs IDA too. It executes the notebook in place and renders the HTML page again.

## Release

Set the version with `uv version <new>`, commit, then publish a GitHub release
tagged `v<new>`. The release workflow builds the package and uploads it to PyPI
through a trusted publisher bound to the `pypi` environment.

## License

MIT. See [LICENSE](https://github.com/thebabush/ida-magic/blob/main/LICENSE).
