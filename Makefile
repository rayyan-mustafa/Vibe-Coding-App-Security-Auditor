.PHONY: test lint api web stack sensors-dry
test:
	python3 -m pytest -q
lint:
	ruff check engine api sensors demo_target tests
	mypy engine api sensors demo_target
sensors-dry:
	python3 -m sensors --dry-run
api:
	SENSORS=dry_run uvicorn api.main:app --reload --port 8000
web:
	cd web && npm run dev
stack:
	docker compose up --build
