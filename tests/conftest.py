"""Shared fixtures: two small ELF programs for tests that need more than one database."""

import shutil
from pathlib import Path
from typing import Final, NamedTuple

import pytest

FIXTURES: Final = Path(__file__).parent / 'fixtures'


class Binaries(NamedTuple):
    """Writable copies of the fixtures. Each program defines functions the other lacks."""

    adder: Path
    scaler: Path


@pytest.fixture
def binaries(tmp_path: Path) -> Binaries:
    # IDA writes its database next to the input, so every test works on its own copies.
    # The second name has a space to exercise selectors that are not a single word.
    return Binaries(
        adder=Path(shutil.copyfile(FIXTURES / 'adder.elf', tmp_path / 'adder')),
        scaler=Path(shutil.copyfile(FIXTURES / 'scaler.elf', tmp_path / 'scaler copy')),
    )
