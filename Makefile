.PHONY: test lint run

test:
	python -m unittest discover -s tests -v

lint:
	python -m bandit -r logsentry -ll

run:
	python -m logsentry samples/security-events.json
