"""Exercise the public extension with a real IPython shell and no IDA installation."""

import ast
import traceback
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import Mock, call

import pytest
from ida_nexus import (
    DatabaseHandle,
    DatabaseInstance,
    DatabaseOpenOptions,
    DiscoveredDatabase,
    InstanceState,
    RemoteError,
)
from IPython.core.interactiveshell import InteractiveShell

import ida_magic
from ida_magic import IdaExecutionError, Listing, TargetError, close_all, open_db

ANSWER = 42
KEYWORD = 32
ERROR_LINE = 3


def _shown(expression: str) -> str:
    """The cell IDA receives when a cell ends in this expression."""
    return f'__ida_magic_show__(({expression}))'


def _cells(handle: Mock) -> list[str]:
    """The user's cells that reached IDA, without the helper sent ahead of them."""
    return [sent.args[0] for sent in handle.execute_python.call_args_list if 'filename' not in sent.kwargs]


def _evaluating(handle: Mock) -> dict[str, object]:
    """Make the handle run cells in this process, the way ida-nexus runs them in IDA."""
    namespace: dict[str, object] = {}

    def execute(code: str, **_: object) -> dict[str, object]:
        module = ast.parse(code.strip(), '<cell>')
        value: object = None
        if isinstance(last := module.body[-1], ast.Expr):
            module.body.pop()
            exec(compile(module, '<cell>', 'exec'), namespace)
            value = eval(compile(ast.Expression(last.value), '<cell>', 'eval'), namespace)
        else:
            exec(compile(module, '<cell>', 'exec'), namespace)
        return {'stdout': '', 'stderr': '', 'result': value}

    handle.execute_python.side_effect = execute
    return namespace


def _instance(path: str, *, binary: bool = True) -> DatabaseInstance:
    return Mock(
        spec=DatabaseInstance,
        record_id=path,
        exe_path=path if binary else '',
        idb_path=path + '.i64',
    )


def _handle(instance: DatabaseInstance) -> Mock:
    handle = Mock(spec=DatabaseHandle, connected=True, instance=instance)
    handle.wait_autoanalysis.return_value = {'complete': True, 'status': 'complete'}
    handle.execute_python.return_value = {'stdout': 'out\n', 'stderr': 'err\n', 'result': ANSWER}
    return handle


@pytest.fixture
def shell(monkeypatch: pytest.MonkeyPatch) -> Iterator[InteractiveShell]:
    ip = InteractiveShell.instance()
    monkeypatch.setattr(ida_magic, 'discover_databases', list)
    yield ip
    if ip.find_cell_magic('ida') is not None:
        ip.run_line_magic('unload_ext', 'ida_magic')
    close_all()
    InteractiveShell.clear_instance()


def test_open_registers_magic_and_keeps_the_lease(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    instance = _instance('/work/sample')
    original, duplicate = _handle(instance), _handle(instance)
    opened = Mock(side_effect=[original, duplicate])
    monkeypatch.setattr(DatabaseHandle, 'open', opened)
    options = DatabaseOpenOptions(processor='metapc')
    assert open_db(Path('/work/sample'), options=options) is original
    opened.assert_called_once_with('/work/sample', options=options)
    original.wait_autoanalysis.assert_called_once_with()
    assert shell.run_cell_magic('ida', '', 'x = 40\nx + 2') == ANSWER
    assert capsys.readouterr() == ('out\n', 'err\n')
    assert open_db('/work/sample.i64') is original
    duplicate.close.assert_called_once()
    assert shell.run_cell_magic('ida', 'sample', 'x + 2') == ANSWER
    assert _cells(original) == [f'x = 40\n{_shown("x + 2")}', _shown('x + 2')]
    shell.run_line_magic('unload_ext', 'ida_magic')
    original.close.assert_called_once()
    assert shell.find_cell_magic('ida') is None


def test_discovery_attaches_to_the_exact_instance_once(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = _instance('/a/lib with spaces'), _instance('/b/other', binary=False)
    first_handle, second_handle = _handle(first), _handle(second)
    attach = Mock(side_effect=[first_handle, second_handle])
    monkeypatch.setattr(DatabaseHandle, 'attach', attach)
    available = [
        DiscoveredDatabase(first, InstanceState.READY),
        DiscoveredDatabase(second, InstanceState.READY),
    ]
    monkeypatch.setattr(ida_magic, 'discover_databases', lambda: available)
    shell.run_line_magic('load_ext', 'ida_magic')
    with pytest.raises(TargetError, match='lib with spaces'):
        shell.run_cell_magic('ida', '', 'x')
    with pytest.raises(TargetError, match=r'other\.i64'):
        shell.run_cell_magic('ida', 'missing', 'x')
    attach.assert_not_called()
    for target in ('lib with spaces', 'lib with spaces.i64', '/a/lib with spaces'):
        assert shell.run_cell_magic('ida', target, 'x') == ANSWER
    assert shell.run_cell_magic('ida', 'other.i64', 'y') == ANSWER
    assert attach.call_args_list == [call(first), call(second)]
    assert _cells(first_handle) == [_shown('x')] * 3
    assert _cells(second_handle) == [_shown('y')]
    close_all()
    first_handle.close.assert_called_once()
    second_handle.close.assert_called_once()


def test_ambiguous_names_need_a_path(shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch) -> None:
    instances = [_instance('/a/dup'), _instance('/b/dup')]
    handles = [_handle(item) for item in instances]
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(side_effect=handles))
    open_db('/a/dup')
    open_db('/b/dup')
    with pytest.raises(TargetError, match='ambiguous') as problem:
        shell.run_cell_magic('ida', 'dup', 'x')
    assert '/a/dup' in str(problem.value)
    assert '/b/dup' in str(problem.value)
    for handle in handles:
        handle.execute_python.assert_not_called()
    assert shell.run_cell_magic('ida', '/b/dup.i64', 'y') == ANSWER
    handles[0].execute_python.assert_not_called()
    handles[1].connected = False
    assert shell.run_cell_magic('ida', '', 'z') == ANSWER
    assert _cells(handles[0]) == [_shown('z')]


def test_empty_or_unavailable_registry(shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch) -> None:
    shell.run_line_magic('load_ext', 'ida_magic')
    with pytest.raises(TargetError, match='open_db'):
        shell.run_cell_magic('ida', '', '1')
    blocked = DiscoveredDatabase(_instance('/a/sample'), InstanceState.BLOCKED)
    monkeypatch.setattr(ida_magic, 'discover_databases', lambda: [blocked])
    with pytest.raises(TargetError, match='unavailable'):
        shell.run_cell_magic('ida', 'sample', '1')


def test_ida_error_includes_its_streams_and_traceback(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    handle = _handle(_instance('/a/sample'))
    handle.execute_python.side_effect = RemoteError(
        'python_exception',
        'bad',
        400,
        {'stdout': 'before\n', 'stderr': 'warning\n', 'traceback': 'ValueError: boom'},
    )
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(return_value=handle))
    open_db('/a/sample')
    with pytest.raises(IdaExecutionError, match='ValueError: boom'):
        shell.run_cell_magic('ida', '', 'raise ValueError("boom")')
    assert capsys.readouterr() == ('before\n', 'warning\n')
    handle.execute_python.side_effect = RemoteError('invalid', 'bad code', 400)
    with pytest.raises(IdaExecutionError, match='bad code'):
        shell.run_cell_magic('ida', '', 'x')


def test_failed_analysis_releases_handle(shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = _handle(_instance('/a/sample'))
    handle.wait_autoanalysis.return_value = {'complete': False, 'status': 'cancelled'}
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(return_value=handle))
    with pytest.raises(RuntimeError, match='cancelled'):
        open_db('/a/sample')
    handle.close.assert_called_once()
    handle.wait_autoanalysis.side_effect = RemoteError('offline', 'gone', 500)
    with pytest.raises(RemoteError):
        open_db('/a/sample')
    assert handle.close.call_count == 2  # one release per failed open
    with pytest.raises(TargetError):
        shell.run_cell_magic('ida', '', 'x')


def test_stateless_options_rejected_before_open(monkeypatch: pytest.MonkeyPatch) -> None:
    opened = Mock()
    monkeypatch.setattr(DatabaseHandle, 'open', opened)
    with pytest.raises(ValueError, match='lease'):
        open_db('/a/sample', options=DatabaseOpenOptions(lease=False))
    opened.assert_not_called()


def test_other_extensions_keep_their_magic(shell: InteractiveShell) -> None:
    other = Mock(return_value='other')
    shell.register_magic_function(other, magic_kind='cell', magic_name='ida')
    with pytest.raises(RuntimeError, match='already registered'):
        shell.run_line_magic('load_ext', 'ida_magic')
    assert shell.find_cell_magic('ida') is other


def test_selector_keeps_literal_braces(shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch) -> None:
    literal = _handle(_instance('/a/{sample}'))
    expanded = _handle(_instance('/a/other'))
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(side_effect=[literal, expanded]))
    open_db('/a/{sample}')
    open_db('/a/other')
    shell.user_ns['sample'] = 'other'
    assert shell.run_cell_magic('ida', '/a/{sample}.i64', 'x') == ANSWER
    expanded.execute_python.assert_not_called()
    assert _cells(literal) == [_shown('x')]


def test_temporarily_unavailable_database_still_counts_for_ambiguity(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch
) -> None:
    records = [
        DiscoveredDatabase(_instance('/a/dup'), InstanceState.BLOCKED),
        DiscoveredDatabase(_instance('/b/dup'), InstanceState.READY),
    ]
    attach = Mock()
    monkeypatch.setattr(DatabaseHandle, 'attach', attach)
    monkeypatch.setattr(ida_magic, 'discover_databases', lambda: records)
    shell.run_line_magic('load_ext', 'ida_magic')
    for target in ('dup', ''):
        with pytest.raises(TargetError, match='ambiguous'):
            shell.run_cell_magic('ida', target, 'x')
    with pytest.raises(TargetError, match='unavailable'):
        shell.run_cell_magic('ida', '/a/dup', 'x')
    attach.assert_not_called()


def test_pseudocode_is_displayed_in_ida_colors(shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch) -> None:
    handle = _handle(_instance('/a/sample'))
    lines = [[[KEYWORD, 'return'], [0, ' a < b;']], [[9, '}']]]
    handle.execute_python.return_value = {
        'stdout': '',
        'stderr': '',
        'result': {'__ida_magic__': 'listing', 'lines': lines},
    }
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(return_value=handle))
    open_db('/a/sample')
    listing = shell.run_cell_magic('ida', '', 'cfunc')
    assert listing == Listing((((KEYWORD, 'return'), (0, ' a < b;')), ((9, '}'),)))
    assert str(listing) == 'return a < b;\n}'
    assert shell.display_formatter is not None
    shown, _ = shell.display_formatter.format(listing)
    assert shown['text/plain'] == 'return a < b;\n}'
    assert '<span class="c32">return</span> a &lt; b;\n<span class="c9">}</span></pre>' in shown['text/html']
    assert '.ida-magic .c32' in shown['text/html']


def test_wrapping_the_last_expression_keeps_the_cell_intact(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = _handle(_instance('/a/sample'))
    namespace = _evaluating(handle)
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(return_value=handle))
    open_db('/a/sample')
    assert shell.run_cell_magic('ida', '', 'x = 40\nx, 2') == (40, 2)
    assert shell.run_cell_magic('ida', '', "\ny = 'é'; (y,\n x + 2)\n") == ('é', ANSWER)
    with pytest.raises(ZeroDivisionError) as problem:
        shell.run_cell_magic('ida', '', 'z = 0\n(\n 1 / z\n)')
    assert traceback.extract_tb(problem.value.__traceback__)[-1].lineno == ERROR_LINE
    # Another client of the lease may reset its namespace between two cells.
    namespace.clear()
    assert shell.run_cell_magic('ida', '', '40 + 2') == ANSWER


def test_cells_without_a_last_expression_are_sent_as_written(
    shell: InteractiveShell, monkeypatch: pytest.MonkeyPatch
) -> None:
    handle = _handle(_instance('/a/sample'))
    monkeypatch.setattr(DatabaseHandle, 'open', Mock(return_value=handle))
    open_db('/a/sample')
    cells = ['x = 1', 'def f(:\n    pass', 'for item in ():\n    item']
    for cell in cells:
        shell.run_cell_magic('ida', '', cell)
    assert handle.execute_python.call_args_list == [call(cell, persist_globals=True) for cell in cells]
