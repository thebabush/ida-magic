"""Execute the example notebook in IDA, then render it as one self-contained HTML page.

    uv run examples/build.py

Needs a configured IDA installation. The notebook is executed in place, in a temporary directory that
holds copies of the two fixture programs, so its outputs are committed alongside its source.
The page needs no network: styles are inline and a content security policy blocks every request.
Each code cell is labelled with where it ran, the notebook kernel or the database a `%%ida` cell selected.
Tag a cell `pseudocode` to highlight its output as C, and a bare `%%ida` cell `db:<name>` to label its database.
"""

import html
import json
import os
import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import mistune
import nbformat
from nbclient import NotebookClient
from pygments import highlight
from pygments.formatters.html import HtmlFormatter
from pygments.lexer import Lexer
from pygments.lexers.c_cpp import CLexer
from pygments.lexers.python import PythonLexer

HERE: Final = Path(__file__).parent
FIXTURES: Final = HERE.parent / 'tests' / 'fixtures'
NOTEBOOK: Final = HERE / 'two-binaries.ipynb'
PAGE: Final = HERE / 'two-binaries.html'
PROGRAMS: Final = ('adder', 'scaler')
MAGIC: Final = '%%ida'
PSEUDOCODE_TAG: Final = 'pseudocode'
DATABASE_TAG: Final = 'db:'
ANSI: Final = re.compile(r'\x1b\[[0-9;]*m')
FIRST_HEADING: Final = re.compile(r'<h1>(.*?)</h1>', re.DOTALL)
TAGS: Final = re.compile(r'<[^>]+>')

_formatter: Final = HtmlFormatter(nowrap=True)
_markdown: Final = mistune.create_markdown(plugins=['table', 'strikethrough'])

STYLE: Final = """
:root {
  color-scheme: light dark;
  --paper: #fbfaf7; --ink: #1d1c1a; --muted: #6b6860; --rule: #dedbd2;
  --code-bg: #f3f1ea; --out-bg: #ffffff; --mark: #fff1b8;
  --kernel: #7a776e; --db0: #b4551d; --db1: #0f7a72; --db2: #6a4fb3;
  --kw: #8a3b9c; --str: #3a7a1e; --com: #8a8679; --num: #a8480f; --fn: #1c5fae; --type: #0f7a72;
  --sans: system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif;
  --mono: ui-monospace, 'SF Mono', 'JetBrains Mono', Menlo, Consolas, 'DejaVu Sans Mono', monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #17171a; --ink: #e7e5df; --muted: #9a978d; --rule: #34343a;
    --code-bg: #1f1f24; --out-bg: #121214; --mark: #4a3f10;
    --kernel: #8d8a80; --db0: #e58a4e; --db1: #4fc4b9; --db2: #a892ee;
    --kw: #d08ae0; --str: #9bcf7a; --com: #7d7a70; --num: #f0a36b; --fn: #7fb4f5; --type: #4fc4b9;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0; background: var(--paper); color: var(--ink);
  font: 16px/1.6 var(--sans); text-rendering: optimizeLegibility;
}
main { max-width: 49rem; margin: 0 auto; padding: 3.5rem 1.5rem 5rem; }
h1 { font-size: 2.1rem; line-height: 1.15; letter-spacing: -0.02em; margin: 0 0 1.2rem; text-wrap: balance; }
h2 { font-size: 1.3rem; line-height: 1.25; letter-spacing: -0.01em; margin: 3rem 0 0.6rem; }
h3 { font-size: 1.05rem; margin: 2rem 0 0.5rem; }
p { margin: 0.7rem 0; max-width: 42rem; text-wrap: pretty; }
a { color: var(--fn); }
strong { font-weight: 650; }
code, pre { font-family: var(--mono); font-variant-ligatures: none; }
:not(pre) > code {
  font-size: 0.87em; padding: 0.08em 0.32em; border-radius: 4px;
  background: var(--code-bg); border: 1px solid var(--rule); white-space: nowrap;
}
h1 code, h2 code { font-size: 0.9em; }
table { border-collapse: collapse; margin: 1rem 0; font-variant-numeric: tabular-nums; }
th, td { padding: 0.3rem 0.9rem 0.3rem 0; text-align: left; border-bottom: 1px solid var(--rule); }

.legend {
  display: flex; flex-wrap: wrap; gap: 0.4rem 1.2rem; align-items: center;
  margin: 1.6rem 0 0; padding: 0.7rem 0; border-block: 1px solid var(--rule);
  font-size: 0.82rem; color: var(--muted);
}
.where { font: 600 0.72rem/1 var(--mono); letter-spacing: 0.04em; text-transform: uppercase; color: var(--accent); }
.where::before {
  content: ''; display: inline-block; width: 0.55rem; height: 0.55rem; margin-right: 0.45rem;
  border-radius: 2px; background: var(--accent);
}
.kernel { --accent: var(--kernel); }
.db0 { --accent: var(--db0); }
.db1 { --accent: var(--db1); }
.db2 { --accent: var(--db2); }

.cell { margin: 1.1rem 0 1.5rem; border-left: 3px solid var(--accent); }
.cell > header { padding: 0 0 0.4rem 0.9rem; }
.cell pre {
  margin: 0; padding: 0.7rem 0.9rem; overflow-x: auto;
  font-size: 0.8rem; line-height: 1.5; tab-size: 4;
}
.source { background: var(--code-bg); }
.output { background: var(--out-bg); border-top: 1px solid var(--rule); }
.cell > .output:last-child, .cell > .source:last-child { border-radius: 0 0 6px 0; }
.cell > header + .source { border-radius: 0 6px 0 0; }
.stderr, .error { color: var(--db0); }
.magic { color: var(--accent); font-weight: 600; }
.output img { max-width: 100%; }

.k, .kc, .kd, .kn, .kr, .ow { color: var(--kw); }
.kt, .nc, .ne, .nb, .bp { color: var(--type); }
.nf, .fm, .nd { color: var(--fn); }
.s, .s1, .s2, .sa, .sb, .sc, .sd, .se, .sh, .si, .sx, .sr, .ss, .dl { color: var(--str); }
.c, .c1, .cm, .ch, .cs, .cp, .cpf { color: var(--com); font-style: italic; }
.m, .mi, .mf, .mh, .mo, .mb, .il { color: var(--num); }

@page { size: A4; margin: 17mm 16mm 18mm; }
@media print {
  :root {
    color-scheme: light;
    --paper: #fff; --ink: #111; --muted: #555; --rule: #cfccc4;
    --code-bg: #f4f2ec; --out-bg: #fff; --mark: #fff1b8;
    --kernel: #7a776e; --db0: #b4551d; --db1: #0f7a72; --db2: #6a4fb3;
    --kw: #8a3b9c; --str: #3a7a1e; --com: #77736a; --num: #a8480f; --fn: #1c5fae; --type: #0f7a72;
  }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { font-size: 10.5pt; line-height: 1.5; }
  main { max-width: none; padding: 0; }
  h1 { font-size: 22pt; }
  h2 { font-size: 13.5pt; margin-top: 20pt; }
  h1, h2, h3, .prose, .cell > header { break-after: avoid; }
  .cell { break-inside: avoid; margin: 8pt 0 12pt; }
  .cell pre { font-size: 7.9pt; line-height: 1.45; overflow: visible; white-space: pre-wrap; overflow-wrap: anywhere; }
  .output { border: 1px solid var(--rule); border-left: 0; }
  p { orphans: 3; widows: 3; max-width: none; }
  a { color: inherit; text-decoration: none; }
}
"""


@dataclass(frozen=True)
class Place:
    """Where a code cell ran: the kernel, or the database its `%%ida` line selected."""

    label: str
    css: str


KERNEL: Final = Place('kernel', 'kernel')


class Places:
    """Give every database selector a stable accent, in order of first appearance."""

    def __init__(self) -> None:
        self.seen: dict[str, Place] = {}

    def of(self, source: str, tags: Sequence[str]) -> Place:
        first = source.split('\n', 1)[0]
        if not first.startswith(MAGIC):
            return KERNEL
        # A bare `%%ida` names no database, so the notebook says which one with a `db:<name>` tag.
        tagged = next((tag[len(DATABASE_TAG) :] for tag in tags if tag.startswith(DATABASE_TAG)), 'database')
        selector = first[len(MAGIC) :].strip() or tagged
        if selector not in self.seen:
            self.seen[selector] = Place(f'IDA · {selector}', f'db{len(self.seen) % 3}')
        return self.seen[selector]


def _text(value: object) -> str:
    """Notebook JSON stores text either whole or as a list of lines."""
    return ''.join(value) if isinstance(value, list) else str(value)


def _highlight(code: str, lexer: Lexer) -> str:
    return highlight(code, lexer, _formatter).rstrip('\n')


def _source(source: str) -> str:
    first, _, rest = source.partition('\n')
    if first.startswith(MAGIC):
        return f'<span class="magic">{html.escape(first)}</span>\n{_highlight(rest, PythonLexer())}'
    return _highlight(source, PythonLexer())


def _output(output: dict[str, object], *, pseudocode: bool) -> str:
    match output['output_type']:
        case 'stream':
            text = _text(output['text']).rstrip('\n')
            if output.get('name') == 'stderr':
                return f'<pre class="output stderr">{html.escape(text)}</pre>'
            body = _highlight(text, CLexer()) if pseudocode else html.escape(text)
            return f'<pre class="output">{body}</pre>'
        case 'error':
            lines = output.get('traceback')
            trace = ANSI.sub('', '\n'.join(str(line) for line in lines)) if isinstance(lines, list) else ''
            return f'<pre class="output error">{html.escape(trace)}</pre>'
        case _:
            data = output.get('data')
            if not isinstance(data, dict):
                return ''
            if 'image/png' in data:
                png = _text(data['image/png']).replace('\n', '')
                return f'<div class="output"><img alt="" src="data:image/png;base64,{png}"></div>'
            return f'<pre class="output">{html.escape(_text(data.get("text/plain", "")))}</pre>'


def _code_cell(cell: dict[str, object], places: Places) -> str:
    source = _text(cell['source'])
    metadata = cell.get('metadata')
    tags = metadata.get('tags', []) if isinstance(metadata, dict) else []
    place = places.of(source, tags)
    outputs = cell.get('outputs')
    rendered = ''.join(
        _output(output, pseudocode=PSEUDOCODE_TAG in tags) for output in (outputs if isinstance(outputs, list) else [])
    )
    return (
        f'<section class="cell {place.css}"><header><span class="where">{html.escape(place.label)}</span></header>'
        f'<pre class="source">{_source(source)}</pre>{rendered}</section>'
    )


def _legend(places: Places) -> str:
    chips = ''.join(
        f'<span class="where {place.css}">{html.escape(place.label)}</span>'
        for place in (KERNEL, *places.seen.values())
    )
    return f'<div class="legend"><span>Each cell is marked with where it runs</span>{chips}</div>'


def render(notebook: dict[str, object]) -> str:
    cells = notebook['cells']
    if not isinstance(cells, list):
        raise TypeError('not a notebook: cells is not a list')
    places = Places()
    blocks: list[str] = []
    for cell in cells:
        if cell['cell_type'] == 'markdown':
            blocks.append(f'<div class="prose">{_markdown(_text(cell["source"]))}</div>')
        elif cell['cell_type'] == 'code':
            blocks.append(_code_cell(cell, places))
    heading = FIRST_HEADING.search(blocks[0]) if blocks else None
    title = html.unescape(TAGS.sub('', heading.group(1))) if heading else 'Notebook'
    # The legend follows the introduction, before the first cell needs it.
    first_cell = next((index for index, block in enumerate(blocks) if block.startswith('<section')), len(blocks))
    lead = max(first_cell - 1, 1) if first_cell else 0
    blocks.insert(lead, _legend(places))
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n"
        f'<title>{html.escape(title)}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n'
        + '\n'.join(blocks)
        + '\n</main>\n</body>\n</html>\n'
    )


def execute() -> None:
    """Run every cell and save the outputs into the notebook, without timestamps so reruns are identical."""
    notebook = nbformat.read(NOTEBOOK, as_version=4)
    with tempfile.TemporaryDirectory() as work:
        for program in PROGRAMS:
            shutil.copyfile(FIXTURES / f'{program}.elf', Path(work) / program)
        # A private state directory keeps discovery separate from the user's own IDA sessions.
        os.environ['IDA_NEXUS_STATE_DIR'] = str(Path(work) / 'nexus')
        NotebookClient(notebook, kernel_name='python3', timeout=600, record_timing=False).execute(cwd=work)
    notebook.metadata.pop('language_info', None)
    nbformat.write(notebook, NOTEBOOK)


def main() -> None:
    execute()
    PAGE.write_text(render(json.loads(NOTEBOOK.read_text(encoding='utf-8'))), encoding='utf-8')


if __name__ == '__main__':
    main()
