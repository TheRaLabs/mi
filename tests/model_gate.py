"""`--require-model`: fail a real-model run in which no model test ran.

The real-model tests skip when they cannot find llama-server and a model, so a run pointed
at the wrong install ends "4 skipped" and exits 0: green, having tested nothing. With the
flag (`make test-model`, CI's model job) that run fails instead. Without it (`make test`,
which deselects the model tests) nothing changes.
"""

import sys

import pytest

MESSAGE = (
    "--require-model: no model test ran. Run `mi init`, or set MI_LLAMA_SERVER and "
    "MI_TEST_MODEL (the skip reasons above say what was looked for)."
)


def pytest_addoption(parser):
    parser.addoption(
        "--require-model",
        action="store_true",
        help="fail the run unless at least one test marked `model` ran",
    )


def pytest_configure(config):
    if config.getoption("require_model"):
        config.pluginmanager.register(_Gate(), "model-gate")


class _Gate:
    def __init__(self):
        self.ran = 0

    def pytest_runtest_logreport(self, report):
        # A test skipped in a fixture never reaches "call"; one skipped in its body does,
        # as skipped. Either way it tested nothing.
        if report.when == "call" and not report.skipped and "model" in report.keywords:
            self.ran += 1

    # Outermost wrapper, so the message comes after pytest's own summary line.
    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_sessionfinish(self, session):
        result = yield
        if self.ran == 0 and session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
            reporter = session.config.pluginmanager.get_plugin("terminalreporter")
            if reporter:
                reporter.write_line(MESSAGE, red=True, bold=True)
            else:
                print(MESSAGE, file=sys.stderr)
        return result
