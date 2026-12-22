"""Run an IPython cell inside IDA with %%ida and ida-nexus."""

from __future__ import annotations

import os
import sys
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING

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

__all__ = ['IdaExecutionError', 'TargetError', 'close_all', 'open_db']

# IDA keeps Python variables on the lease, so always reuse it for the same live IDB.
_handles: dict[str, DatabaseHandle] = {}


class TargetError(LookupError):
    """The cell could not select one live database."""


class IdaExecutionError(RuntimeError):
    """Python failed in IDA. The message includes the remote traceback when available."""


def open_db(
    path: str | os.PathLike[str], *, options: DatabaseOpenOptions | None = None
) -> DatabaseHandle:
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
    matches = [
        (item, state) for item, state in instances.values() if not target or _matches(item, target)
    ]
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


@no_var_expand
def _ida(line: str, cell: str) -> object:
    """Run a cell in IDA. Use %%ida filename when several databases are open."""
    __tracebackhide__ = True
    handle = _handle_for(line.strip())
    try:
        execution = handle.execute_python(cell, persist_globals=True)
    except RemoteError as error:
        sys.stdout.write(str(error.details.get('stdout') or ''))
        sys.stderr.write(str(error.details.get('stderr') or ''))
        message = str(error.details.get('traceback') or f'{error.code}: {error}')
        raise IdaExecutionError(message) from None
    sys.stdout.write(execution['stdout'])
    sys.stderr.write(execution['stderr'])
    return execution['result']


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
