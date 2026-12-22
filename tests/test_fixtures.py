"""Keep the committed binaries small, distinct and in step with what the tests ask of them."""

from pathlib import Path

from conftest import Binaries

MAX_BYTES = 4096


def _symbols(path: Path) -> set[bytes]:
    # The ELF string table is NUL separated, so a plain split finds every symbol name.
    return set(path.read_bytes().split(b'\0'))


def test_fixtures_are_small_distinct_elf_files(binaries: Binaries) -> None:
    for path in binaries:
        data = path.read_bytes()
        assert data.startswith(b'\x7fELF')
        assert len(data) <= MAX_BYTES
    assert binaries.adder.read_bytes() != binaries.scaler.read_bytes()


def test_each_fixture_names_functions_the_other_lacks(binaries: Binaries) -> None:
    adder, scaler = _symbols(binaries.adder), _symbols(binaries.scaler)
    assert {b'fixture_add', b'fixture_increment'} <= adder
    assert b'fixture_scale' in scaler
    assert b'fixture_scale' not in adder
    assert b'fixture_add' not in scaler
