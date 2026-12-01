.PHONY: doc tests

clean:
	@rm -rf build dist public .ruff_cache .pytest_cache
	@rm -rf src/*.egg-info
	@find src \( -name '*.py[co]' -o -name '__pycache__' \) -delete
	@rm -rf doc/_build/*

upgrade-precommit:
	uvx pre-commit autoupdate

install: clean
	git init
	uvx pre-commit install
	$(MAKE) upgrade-precommit

tests:
	uvx pytest

qa:
	uvx ruff check src
	uvx ruff format --check src

qa-fix:
	uvx ruff check --fix src
	uvx ruff format src

doc:
	uvx --from sphinx --with sphinx-rtd-theme sphinx-build -b html doc doc/_build


wheel:
	uvx build --wheel
