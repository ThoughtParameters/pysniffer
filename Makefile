# Makefile for pysniffer

.DEFAULT_GOAL := help

# Use shell a bit more powerfully
SHELL := /bin/bash

# Project variables
PYTHON := python3
VENV_DIR := .venv
PYTHON_VENV := $(VENV_DIR)/bin/python

.PHONY: help
help:
	@echo "Commands:"
	@echo "  venv          : Creates a Python virtual environment."
	@echo "  install       : Installs production dependencies from pyproject.toml."
	@echo "  install-dev   : Installs all development and testing dependencies."
	@echo "  test          : Runs tests with pytest and generates a coverage report."
	@echo "  lint          : Runs static analysis tools (black, isort, flake8, mypy)."
	@echo "  format        : Formats the code using black and isort."
	@echo "  run           : Runs the pysniffer application."
	@echo "  clean         : Removes temporary files and the virtual environment."
	@echo "  docker-build  : Builds the Docker image for the application."
	@echo "  docker-run    : Runs the application inside a Docker container."
	@echo "  docker-compose-up: Starts the application using Docker Compose."
	@echo "  docker-compose-down: Stops the application using Docker Compose."

.PHONY: venv
venv:
	@if [ ! -d "$(VENV_DIR)" ]; then \
		echo ">>> Creating virtual environment..."; \
		$(PYTHON) -m venv $(VENV_DIR); \
		echo ">>> Virtual environment created at $(VENV_DIR)"; \
	else \
		echo ">>> Virtual environment already exists."; \
	fi

.PHONY: install
install: venv
	@echo ">>> Installing production dependencies..."
	$(PYTHON_VENV) -m pip install --upgrade pip
	$(PYTHON_VENV) -m pip install .

.PHONY: install-dev
install-dev: venv
	@echo ">>> Installing development dependencies..."
	$(PYTHON_VENV) -m pip install --upgrade pip
	$(PYTHON_VENV) -m pip install -e ".[dev]"
	@echo ">>> Installation complete."

.PHONY: test
test:
	@echo ">>> Running tests..."
	$(PYTHON_VENV) -m pytest --cov=src/pysniffer tests/
	@echo ">>> Tests complete."

.PHONY: lint
lint:
	@echo ">>> Running linters..."
	@echo "--> Running black check..."
	$(PYTHON_VENV) -m black --check .
	@echo "--> Running isort check..."
	$(PYTHON_VENV) -m isort --check-only .
	@echo "--> Running flake8..."
	$(PYTHON_VENV) -m flake8 src tests
	@echo "--> Running mypy..."
	$(PYTHON_VENV) -m mypy src
	@echo ">>> Linting complete."

.PHONY: format
format:
	@echo ">>> Formatting code..."
	$(PYTHON_VENV) -m black .
	$(PYTHON_VENV) -m isort .
	@echo ">>> Formatting complete."

.PHONY: run
run:
	@echo ">>> Running pysniffer..."
	$(PYTHON_VENV) -m pysniffer

.PHONY: clean
clean:
	@echo ">>> Cleaning up..."
	rm -rf $(VENV_DIR)
	rm -rf `find . -name __pycache__`
	rm -f `find . -type f -name '*.py[co]' `
	rm -f `find . -type f -name '*~' `
	rm -rf .pytest_cache
	rm -rf .mypy_cache
	rm -rf build
	rm -rf dist
	rm -rf *.egg-info
	rm -f .coverage
	@echo ">>> Cleanup complete."

# --- Docker Commands ---
.PHONY: docker-build
docker-build:
	@echo ">>> Building Docker image..."
	docker build -t pysniffer:latest .

.PHONY: docker-run
docker-run:
	@echo ">>> Running pysniffer in Docker..."
	docker run --rm -it --net=host pysniffer:latest

.PHONY: docker-compose-up
docker-compose-up:
	@echo ">>> Starting with Docker Compose..."
	docker-compose up --build

.PHONY: docker-compose-down
docker-compose-down:
	@echo ">>> Stopping Docker Compose services..."
	docker-compose down
