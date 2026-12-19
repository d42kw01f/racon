from __future__ import annotations

import re
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

_WORK_ROOT = Path(__file__).resolve().parent.parent / ".test-work"


@pytest.fixture
def workdir(request: pytest.FixtureRequest) -> Iterator[Path]:
    """Per-test scratch directory inside the workspace.

    We deliberately do not use pytest's ``tmp_path`` here: Python on Windows
    creates its temporary directories with mode 0o700, which the DSH sandbox
    token cannot read back. A normally-created directory inherits the
    workspace permissions and works in both sandboxed and normal runs.
    """
    _WORK_ROOT.mkdir(exist_ok=True)
    safe_node_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", request.node.nodeid)[:60]
    path = _WORK_ROOT / f"{safe_node_id}_{uuid.uuid4().hex[:8]}"
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)

