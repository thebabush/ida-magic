"""Run a real Jupyter kernel, two ida-nexus workers and the installed cell magic."""

from pathlib import Path

import pytest
from nbclient import NotebookClient
from nbformat.v4 import new_code_cell, new_notebook

from conftest import Binaries

pytestmark = pytest.mark.ida


def test_two_databases_in_a_notebook(tmp_path: Path, binaries: Binaries, monkeypatch: pytest.MonkeyPatch) -> None:
    # Private copies keep generated IDBs and discovery separate from the user's sessions.
    monkeypatch.setenv('IDA_NEXUS_STATE_DIR', str(tmp_path / 'nexus'))
    assert {path.name for path in binaries} == {'adder', 'scaler copy'}
    cells = {
        'open': "from ida_magic import open_db\nadder = open_db('adder')",
        'single': """%%ida
import sys
marker = 40
print('stdout from IDA')
print('stderr from IDA', file=sys.stderr)
names = {db.functions.get_name(function) for function in db.functions.get_all()}
assert {'fixture_add', 'fixture_increment'} <= names
assert 'fixture_scale' not in names
marker + 1""",
        'open_second': "scaler = open_db('scaler copy')",
        'ambiguous': '%%ida\nmarker = 0',
        'other': """%%ida scaler copy
import ida_nalt
assert 'marker' not in globals() and 'names' not in globals()
assert db.functions.get_by_name('fixture_scale') is not None
assert db.functions.get_by_name('fixture_add') is None
marker = 3
ida_nalt.get_root_filename()""",
        'reopen': "assert open_db('adder.i64') is adder",
        'same': '%%ida adder.i64\nmarker + 2',
        'pseudocode': "%%ida adder\ndb.functions.get_pseudocode(db.functions.get_by_name('fixture_add'))",
        'microcode': "%%ida adder\ndb.functions.get_microcode(db.functions.get_by_name('fixture_add')).raw_mba",
        'failure': "%%ida adder\nprint('before error')\nraise ValueError('bad input')",
        'separate': '%%ida scaler copy\nmarker',
        'cleanup': '%unload_ext ida_magic\nassert not adder.connected and not scaler.connected',
    }
    notebook = new_notebook(cells=[new_code_cell(code) for code in cells.values()])
    client = NotebookClient(notebook, kernel_name='python3', timeout=600, allow_errors=True)
    client.execute(cwd=str(tmp_path))
    outputs = {name: cell.outputs for name, cell in zip(cells, notebook.cells, strict=True)}
    errors = {name: entry for name, entries in outputs.items() for entry in entries if entry.output_type == 'error'}
    assert set(errors) == {'ambiguous', 'failure'}, errors
    assert errors['ambiguous'].ename == 'TargetError'
    assert errors['failure'].ename == 'IdaExecutionError'
    assert 'ValueError: bad input' in errors['failure'].evalue
    assert outputs['failure'][0].text == 'before error\n'
    streams = {entry.name: entry.text for entry in outputs['single'] if entry.output_type == 'stream'}
    assert streams == {'stdout': 'stdout from IDA\n', 'stderr': 'stderr from IDA\n'}
    assert outputs['single'][-1].data['text/plain'] == '41'
    assert outputs['other'][-1].data['text/plain'] == "'scaler copy'"
    assert outputs['same'][-1].data['text/plain'] == '42'
    pseudocode, microcode = outputs['pseudocode'][-1].data, outputs['microcode'][-1].data
    assert '__fastcall fixture_add(' in pseudocode['text/plain']
    assert '<span class="c32">return</span>' in pseudocode['text/html']
    assert 'fixture_increment' in microcode['text/plain']
    assert '<pre class="ida-magic">' in microcode['text/html']
    assert '\x01' not in pseudocode['text/plain'] + microcode['text/plain']
    assert outputs['separate'][-1].data['text/plain'] == '3'
    assert (tmp_path / 'adder.i64').is_file()
    assert (tmp_path / 'scaler copy.i64').is_file()
