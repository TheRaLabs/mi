.PHONY: test test-model test-all lint fmt build eval

# The one verify target: unit + integration tests against fakes, plus lint.
test:
	uv run ruff check .
	uv run pytest -q -m "not model" -n auto --maxprocesses 6 --dist worksteal

# Needs the real llama.cpp binary and the tier-1 model (mi init, or MI_LLAMA_SERVER/MI_TEST_MODEL).
# --require-model fails the run when every model test skipped, rather than passing it.
test-model:
	uv run pytest -q -m model --require-model

test-all: test test-model

lint:
	uv run ruff check .
	uv run ruff format --check .

fmt:
	uv run ruff format .
	uv run ruff check --fix .

build:
	uv build

eval:
	uv run mi eval --out evals/results/
