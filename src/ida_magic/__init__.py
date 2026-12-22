"""Run an IPython cell inside IDA with %%ida and ida-nexus."""

from __future__ import annotations

import ast
import html
import io
import os
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from ida_nexus import (
    DatabaseHandle,
    DatabaseOpenOptions,
    InstanceState,
    RemoteError,
    discover_databases,
)
from IPython.core.getipython import get_ipython
from IPython.core.magic import no_var_expand

if TYPE_CHECKING:
    from ida_nexus import DatabaseInstance
    from IPython.core.interactiveshell import InteractiveShell

__all__ = ['IdaExecutionError', 'Listing', 'TargetError', 'close_all', 'open_db']

# IDA keeps Python variables on the lease, so always reuse it for the same live IDB.
_handles: dict[str, DatabaseHandle] = {}


_SHOW: Final = '__ida_magic_show__'
_REMOTE_FILENAME: Final = '<ida-magic>'

# Runs in IDA, where ida_magic may not be installed, so it only uses IDAPython.
# A value it cannot describe goes back unchanged, and so does every value if it fails.
_REMOTE: Final = r"""
def __ida_magic_show__(value):
    try:
        import ida_hexrays
        import ida_lines

        def spans(line):
            found, stack, at = [], [], 0
            while at < len(line):
                mark = line[at]
                if mark == ida_lines.COLOR_ON:
                    # An address or span tag carries a payload and is not a color.
                    size = ida_lines.tag_skipcode(line[at:])
                    if size == 2:
                        stack.append(ord(line[at + 1]))
                    at += max(size, 1)
                    continue
                if mark == ida_lines.COLOR_OFF:
                    code = ord(line[at + 1]) if at + 1 < len(line) else 0
                    if code in stack:
                        del stack[len(stack) - 1 - stack[::-1].index(code)]
                    at += 2
                    continue
                if mark == ida_lines.COLOR_INV:
                    at += 1
                    continue
                if mark == ida_lines.COLOR_ESC:
                    at += 1
                color = stack[-1] if stack else 0
                if found and found[-1][0] == color:
                    found[-1][1] += line[at : at + 1]
                else:
                    found.append([color, line[at : at + 1]])
                at += 1
            return found

        class Printer(ida_hexrays.vd_printer_t):
            def __init__(self):
                ida_hexrays.vd_printer_t.__init__(self)
                self.text = []

            def _print(self, indent, line):
                self.text.append(' ' * indent + line)
                return 1

        # IDA Domain wrappers keep the IDAPython object under one of these names.
        wrapped = (getattr(value, name, None) for name in ('raw_cfunc', 'raw_mba', 'raw_block', 'raw_instruction'))
        target = next((inner for inner in wrapped if inner is not None), value)
        if isinstance(target, (ida_hexrays.cfuncptr_t, ida_hexrays.cfunc_t)):
            code = target.get_pseudocode()
            lines = [code[index].line for index in range(len(code))]
        elif isinstance(target, (ida_hexrays.mba_t, ida_hexrays.mblock_t)):
            printer = Printer()
            target._print(printer)
            lines = ''.join(printer.text).rstrip('\n').split('\n')
        elif isinstance(target, ida_hexrays.minsn_t):
            lines = [target._print()]
        else:
            return value
        return {'__ida_magic__': 'listing', 'lines': [spans(line) for line in lines]}
    except Exception:
        return value
"""

# One name per group of IDA color codes. Each group has a light and a dark color.
_PALETTE: Final[dict[str, tuple[str, str, tuple[int, ...]]]] = {
    'keyword': ('#000080', '#82aaff', (5, 32)),
    'type': ('#2b5797', '#7dcfff', (23,)),
    'variable': ('#007070', '#4fd6be', (24, 33)),
    'name': ('#0000ff', '#6cb6ff', (6, 7, 8, 25, 26, 36, 37, 38)),
    'import': ('#c000c0', '#ff7edb', (34,)),
    'number': ('#008000', '#7ee787', (10, 12, 30, 31)),
    'string': ('#00a000', '#a5d6a7', (11, 29)),
    'macro': ('#800080', '#c792ea', (28,)),
    'comment': ('#808080', '#8b949e', (2, 3, 4, 19)),
    'error': ('#ff0000', '#ff6b6b', (18,)),
}


def _style() -> str:
    colors = ';'.join(f'--ida-{name}:light-dark({light},{dark})' for name, (light, dark, _) in _PALETTE.items())
    rules = ''.join(
        f'{",".join(f".ida-magic .c{code}" for code in codes)}{{color:var(--ida-{name})}}'
        for name, (_, _, codes) in _PALETTE.items()
    )
    # light-dark() follows color-scheme. These hosts mark their theme without setting it.
    dark = '[data-jp-theme-light="false"] .ida-magic,body.vscode-dark .ida-magic{color-scheme:dark}'
    light = '[data-jp-theme-light="true"] .ida-magic,body.vscode-light .ida-magic{color-scheme:light}'
    return f'<style>.ida-magic{{{colors};margin:0;white-space:pre;overflow-x:auto}}{dark}{light}{rules}</style>'


_STYLE: Final = _style()

type Span = tuple[int, str]


@dataclass(frozen=True, repr=False)
class Listing:
    """Text from IDA, such as pseudocode or microcode, with the IDA color code of each span.

    Jupyter shows it in color. `str()` gives the plain text.
    """

    lines: tuple[tuple[Span, ...], ...]

    def __str__(self) -> str:
        return '\n'.join(''.join(text for _, text in line) for line in self.lines)

    __repr__ = __str__

    def _repr_html_(self) -> str:
        body = '\n'.join(
            ''.join(
                f'<span class="c{code}">{html.escape(text)}</span>' if code else html.escape(text)
                for code, text in line
            )
            for line in self.lines
        )
        return f'{_STYLE}<pre class="ida-magic">{body}</pre>'


class TargetError(LookupError):
    """The cell could not select one live database."""


class IdaExecutionError(RuntimeError):
    """Python failed in IDA. The message includes the remote traceback when available."""


def open_db(path: str | os.PathLike[str], *, options: DatabaseOpenOptions | None = None) -> DatabaseHandle:
    """Open a binary or IDB, wait for analysis and register %%ida in the current shell.

    Pass ida-nexus options to choose the processor or IDB location. Opening the
    same database again reuses its handle and the variables saved by previous cells.
    """
    if options is not None and not options.lease:
        msg = '%%ida needs a lease to preserve variables between cells'
        raise ValueError(msg)
    if (shell := get_ipython()) is not None and shell.extension_manager is not None:
        shell.extension_manager.load_extension(__name__)
    with ExitStack() as pending:
        handle = DatabaseHandle.open(os.fspath(path), options=options)
        pending.callback(handle.close)
        status = handle.wait_autoanalysis()
        if not status['complete']:
            msg = f'IDA analysis of {path} did not complete ({status["status"]})'
            raise RuntimeError(msg)
        key = handle.instance.record_id
        existing = _handles.get(key)
        if existing is not None and existing.connected:
            return existing
        _handles[key] = handle
        pending.pop_all()
        return handle


def close_all() -> None:
    """Release every lease acquired by open_db or %%ida in this kernel."""
    with ExitStack() as stack:
        for handle in _handles.values():
            stack.callback(handle.close, wait_for_database=True)
        _handles.clear()


def _matches(instance: DatabaseInstance, target: str) -> bool:
    requested = Path(target).expanduser()
    paths = [Path(p) for p in (instance.exe_path, instance.idb_path) if p]
    if target == requested.name:
        return any(path.name == target for path in paths)
    return requested.resolve() in paths


def _handle_for(target: str) -> DatabaseHandle:
    # A busy worker still owns its name. Dropping it could silently redirect a cell
    # to another database with the same basename.
    instances = {
        record.instance.record_id: (record.instance, record.state)
        for record in discover_databases()
        if record.state is not InstanceState.DEAD
    }
    # Keep held leases usable even if a discovery poll misses a busy database.
    for key, handle in list(_handles.items()):
        if handle.connected:
            instances[key] = (handle.instance, InstanceState.READY)
        else:
            del _handles[key]
    if not instances:
        msg = "No open IDA databases. Call open_db('path/to/binary') first."
        raise TargetError(msg)
    matches = [(item, state) for item, state in instances.values() if not target or _matches(item, target)]
    if len(matches) != 1:
        selector = f'%%ida {target}' if target else '%%ida'
        reason = 'is ambiguous' if matches else 'matches no database'
        choices = '\n'.join(sorted(item.idb_path for item, _ in instances.values()))
        msg = f'{selector} {reason}. Specify a binary or IDB path.\n{choices}'
        raise TargetError(msg)
    instance, state = matches[0]
    if state is not InstanceState.READY:
        msg = f'{instance.idb_path} is temporarily unavailable'
        raise TargetError(msg)
    key = instance.record_id
    if key not in _handles:
        _handles[key] = DatabaseHandle.attach(instance)
    return _handles[key]


def _show_last_expression(cell: str) -> str | None:
    """Pass the cell's last expression through the remote helper, keeping every line number."""
    cell = cell.strip()
    try:
        body = ast.parse(cell).body
    except SyntaxError:
        # IDA reports the error against the code as written.
        return None
    if not body or not isinstance(body[-1], ast.Expr):
        return None
    last = body[-1].value
    if last.end_lineno is None or last.end_col_offset is None:
        return None
    # The ast counts columns in UTF-8 bytes and splits lines as Python does.
    lines = [text.encode() for text in io.StringIO(cell, newline='')]

    def insert(row: int, column: int, text: bytes) -> None:
        lines[row - 1] = lines[row - 1][:column] + text + lines[row - 1][column:]

    # The inner parentheses keep a bare tuple a single argument.
    insert(last.end_lineno, last.end_col_offset, b'))')
    insert(last.lineno, last.col_offset, f'{_SHOW}(('.encode())
    return b''.join(lines).decode()


def _decode(result: object) -> object:
    """Turn the remote helper's description of an IDA object into a displayable value."""
    match result:
        case {'__ida_magic__': 'listing', 'lines': list() as lines}:
            return Listing(tuple(tuple((int(code), str(text)) for code, text in line) for line in lines))
        case _:
            return result


@no_var_expand
def _ida(line: str, cell: str) -> object:
    """Run a cell in IDA. Use %%ida filename when several databases are open."""
    __tracebackhide__ = True
    handle = _handle_for(line.strip())
    shown = _show_last_expression(cell)
    try:
        if shown is not None:
            # Defined before every such cell because other clients of the lease can reset its namespace.
            handle.execute_python(_REMOTE, persist_globals=True, filename=_REMOTE_FILENAME)
        execution = handle.execute_python(shown or cell, persist_globals=True)
    except RemoteError as error:
        sys.stdout.write(str(error.details.get('stdout') or ''))
        sys.stderr.write(str(error.details.get('stderr') or ''))
        message = str(error.details.get('traceback') or f'{error.code}: {error}')
        raise IdaExecutionError(message) from None
    sys.stdout.write(execution['stdout'])
    sys.stderr.write(execution['stderr'])
    return _decode(execution['result'])


def load_ipython_extension(ipython: InteractiveShell) -> None:
    """Register %%ida when IPython runs %load_ext ida_magic."""
    current = ipython.find_cell_magic('ida')
    if current is not None and current is not _ida:
        msg = 'Another extension has already registered %%ida'
        raise RuntimeError(msg)
    ipython.register_magic_function(_ida, magic_kind='cell', magic_name='ida')


def unload_ipython_extension(ipython: InteractiveShell) -> None:
    """Remove our cell magic and release its leases."""
    if ipython.find_cell_magic('ida') is _ida:
        del ipython.magics_manager.magics['cell']['ida']
    close_all()
