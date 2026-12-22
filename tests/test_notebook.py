"""Run a real Jupyter kernel, two ida-nexus workers and the installed cell magic."""

import shutil
import sys
from pathlib import Path

import pytest
from nbclient import NotebookClient
from nbformat.v4 import new_code_cell, new_notebook

pytestmark = pytest.mark.ida


def test_two_databases_in_a_notebook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Private copies keep generated IDBs and discovery separate from the user's sessions.
    monkeypatch.setenv('IDA_NEXUS_STATE_DIR', str(tmp_path / 'nexus'))
    sample = shutil.which('true') or sys.executable
    for name in ('first', 'second file'):
        shutil.copyfile(sample, tmp_path / name)
    cells = {
        'open': "from ida_magic import open_db\nfirst = open_db('first')",
        'single': """%%ida
import sys
marker = 40
print('stdout from IDA')
print('stderr from IDA', file=sys.stderr)
assert any(db.functions.get_all())
marker + 1""",
        'open_second': "second = open_db('second file')",
        'ambiguous': '%%ida\nmarker = 0',
        'other': """%%ida second file
import ida_nalt
assert 'marker' not in globals()
marker = 3
ida_nalt.get_root_filename()""",
        'reopen': "assert open_db('first.i64') is first",
        'same': '%%ida first.i64\nmarker + 2',
        'failure': "%%ida first\nprint('before error')\nraise ValueError('bad input')",
        'separate': '%%ida second file\nmarker',
        'cleanup': '%unload_ext ida_magic\nassert not first.connected and not second.connected',
    }
    notebook = new_notebook(cells=[new_code_cell(code) for code in cells.values()])
    client = NotebookClient(notebook, kernel_name='python3', timeout=600, allow_errors=True)
    client.execute(cwd=str(tmp_path))
    outputs = {name: cell.outputs for name, cell in zip(cells, notebook.cells, strict=True)}
    errors = {
        name: entry
        for name, entries in outputs.items()
        for entry in entries
        if entry.output_type == 'error'
    }
    assert set(errors) == {'ambiguous', 'failure'}, errors
    assert errors['ambiguous'].ename == 'TargetError'
    assert errors['failure'].ename == 'IdaExecutionError'
    assert 'ValueError: bad input' in errors['failure'].evalue
    assert outputs['failure'][0].text == 'before error\n'
    streams = {
        entry.name: entry.text for entry in outputs['single'] if entry.output_type == 'stream'
    }
    assert streams == {'stdout': 'stdout from IDA\n', 'stderr': 'stderr from IDA\n'}
    assert outputs['single'][-1].data['text/plain'] == '41'
    assert outputs['other'][-1].data['text/plain'] == "'second file'"
    assert outputs['same'][-1].data['text/plain'] == '42'
    assert outputs['separate'][-1].data['text/plain'] == '3'
    assert (tmp_path / 'first.i64').is_file()
    assert (tmp_path / 'second file.i64').is_file()
