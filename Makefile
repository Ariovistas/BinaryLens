.PHONY: install lint format test qualify demo serve docker screenshots clean

install:            ## editable install with every extra
	pip install -e ".[dev,web,pdf]"

lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .

test:
	pytest -q

qualify:            ## run the tests and rewrite docs/QUALIFICATION.md
	python scripts/qualification.py

demo:
	binarylens demo --out binarylens-demo

serve: demo
	binarylens -w binarylens-demo/workspace serve

docker:
	docker compose up --build

screenshots:        ## needs PyQt6-WebEngine and a display (or xvfb-run)
	python scripts/screenshots.py

clean:
	rm -rf binarylens-demo ci-demo build dist .pytest_cache .ruff_cache .hypothesis
