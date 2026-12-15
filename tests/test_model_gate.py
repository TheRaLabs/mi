"""`--require-model` turns an all-skipped real-model run into a failure (model_gate.py).

Each test runs a tiny inner pytest session with the gate loaded, shaped like
test_model_real.py: model-marked tests that skip from a fixture when nothing is installed.
"""

import pytest

MODEL_TESTS = """
import pytest

pytestmark = pytest.mark.model


@pytest.fixture(scope="module")
def real():
    if not {installed}:
        pytest.skip("no llama-server and model found")


def test_one(real):
    pass


def test_two(real):
    pass


def test_platform_only():
    pytest.skip("not on this platform")  # skips in the call phase, not in setup
"""


@pytest.fixture
def inner(pytester):
    pytester.makeini("[pytest]\nmarkers =\n    model: needs a real model\n")

    def run(*args, installed=False):
        pytester.makepyfile(test_model=MODEL_TESTS.format(installed=installed))
        return pytester.runpytest("-p", "model_gate", *args)

    run.pytester = pytester
    return run


def test_all_model_tests_skipped_fails_the_run(inner):
    result = inner("-m", "model", "--require-model")
    result.assert_outcomes(skipped=3)
    assert result.ret == pytest.ExitCode.TESTS_FAILED
    result.stdout.fnmatch_lines(["*--require-model: no model test ran*"])


def test_a_model_test_that_ran_passes_the_run(inner):
    result = inner("-m", "model", "--require-model", installed=True)
    result.assert_outcomes(passed=2, skipped=1)
    assert result.ret == pytest.ExitCode.OK
    assert "no model test ran" not in result.stdout.str()


def test_a_test_without_the_model_marker_does_not_count(inner):
    inner.pytester.makepyfile(test_plain="def test_plain():\n    pass\n")
    result = inner("--require-model")
    result.assert_outcomes(passed=1, skipped=3)
    assert result.ret == pytest.ExitCode.TESTS_FAILED


def test_without_the_flag_an_all_skipped_run_still_passes(inner):
    # `make test` deselects the model tests and must stay quiet about them.
    result = inner("-m", "model")
    result.assert_outcomes(skipped=3)
    assert result.ret == pytest.ExitCode.OK
