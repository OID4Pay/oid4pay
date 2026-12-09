"""This pins the example's output so it cannot drift from the SDK: if a
verifier error code or the amount rule changes, this fails until the golden
file is updated."""

import subprocess
import sys
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_try_the_verifier_prints_the_golden_output():
    result = subprocess.run(
        [sys.executable, "-m", "oid4pay_oid4ac.try_the_verifier"],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert result.stderr == ""
    assert result.stdout == (EXAMPLES / "try_the_verifier.golden.txt").read_text()
