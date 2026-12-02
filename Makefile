.PHONY: install test lint run docker migrate up down

install:
	pip install -r requirements.txt

test:
	pytest

lint:
	ruff check app core ml chain tests

run:
	uvicorn app.main:app --host 127.0.0.1 --port 8443 --reload

docker:
	docker build -t ai-crypto-shield .

up:
	docker compose up -d --build

down:
	docker compose down

migrate:
	alembic upgrade head

.PHONY: coverage
coverage:
	pytest --cov=app --cov=core --cov=ml --cov=chain --cov-report=term-missing

.PHONY: attack
attack:
	python main.py attack

.PHONY: bench
bench:
	python scripts/bench.py 15
