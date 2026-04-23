# Makefile for scanner-worker project

.PHONY: help install dev test lint format clean docker-up docker-down

help:
	@echo "Scanner Worker Management Commands"
	@echo "=================================="
	@echo "make install      - Install dependencies"
	@echo "make dev          - Start development environment"
	@echo "make test         - Run unit tests"
	@echo "make lint         - Run code linting"
	@echo "make format       - Format code with black/isort"
	@echo "make clean        - Clean up cache and temp files"
	@echo "make docker-up    - Start docker-compose stack"
	@echo "make docker-down  - Stop docker-compose stack"
	@echo "make migrations   - Run database migrations"

install:
	pip install -r requirements.txt
	pip install pytest pytest-cov black isort flake8

dev:
	@echo "Starting development environment..."
	celery -A worker.celery_app worker --loglevel=info

test:
	pytest tests/ -v --cov=worker --cov-report=html

lint:
	flake8 worker tests
	black --check worker tests
	isort --check-only worker tests

format:
	black worker tests
	isort worker tests

clean:
	find . -type d -name __pycache__ -exec rm -r {} +
	find . -type f -name '*.pyc' -delete
	rm -rf .pytest_cache .coverage htmlcov
	rm -rf *.egg-info dist build

docker-up:
	docker-compose up -d
	@echo "Stack started. Flower available at http://localhost:5555"

docker-down:
	docker-compose down

docker-logs:
	docker-compose logs -f celery-worker

migrations:
	python -c "from worker.connections import init_db; init_db(); print('Database initialized!')"
