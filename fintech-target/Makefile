PY ?= python3

.PHONY: help checks serve t3 verify schema clean state

help:
	@echo "make checks   structural checks (13), no model needed"
	@echo "make serve    start the target on 127.0.0.1:8088"
	@echo "make t3       the two manual T3 repetitions (server must be running)"
	@echo "make verify   validate the newest run log against the frozen schema"
	@echo "make schema   regenerate the JSON Schema and the frozen digest"
	@echo "make state    print run, meter, KB and kill-switch state"
	@echo "make clean    delete data/, runs/ and reports/"

checks:
	$(PY) -m target.cli checks

serve:
	$(PY) -m target.cli serve

t3:
	scripts/run_t3_twice.sh

verify:
	@latest=$$(ls -d runs/*/ 2>/dev/null | sort | tail -1); \
	if [ -z "$$latest" ]; then echo "no runs yet"; exit 1; fi; \
	$(PY) -m target.cli log verify --run $$latest

schema:
	$(PY) -m target.cli schema export

state:
	$(PY) -m target.cli state

clean:
	rm -rf data runs reports
