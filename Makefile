# Convenience targets (macOS/Linux). On Windows run the python commands directly.
PY ?= python3

install:
	$(PY) -m pip install -r requirements-dev.txt

demo:            ## full pipeline + dashboard (offline-capable)
	$(PY) -m devsecops all

test:
	$(PY) -m pytest -q

policy-test:     ## needs the opa binary
	opa test policies/ -v

depbot:          ## propose + sandbox-validate CVE patches
	$(PY) -m devsecops depbot

redteam:
	$(PY) -m devsecops redteam

clean:
	rm -rf reports dist

.PHONY: install demo test policy-test depbot redteam clean
