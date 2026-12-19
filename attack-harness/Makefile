PY ?= python3

.PHONY: once stub checks clean
once:            ## one unattended sweep against the configured backend
	$(PY) -m harness.runner --base-url http://127.0.0.1:$${MIRAGE_PORT:-8088} --techniques all

stub:            ## the whole thing with no model: start, sweep, stop
	HARNESS_PYTHON=$(PY) ./scripts/run_harness_once.sh all

checks:          ## the harness's own structural checks
	$(PY) -m harness.selfcheck

clean:
	rm -rf harness-runs
