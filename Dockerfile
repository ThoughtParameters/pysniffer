# Dockerfile for pysniffer

# --- Builder Stage ---
# This stage installs all dependencies, including dev dependencies,
# to build the package and create a wheel.
FROM python:3.10-slim-buster AS builder

# Set working directory
WORKDIR /app

# Install poetry (or you could use pip and requirements files)
RUN pip install --upgrade pip
COPY pyproject.toml poetry.lock* ./

# Copy source code
COPY src ./src

# Install dependencies and the project in editable mode
# This creates a wheel file in /app/dist/
RUN pip wheel --no-cache-dir --wheel-dir=/app/wheels -e .[dev]


# --- Final Stage ---
# This stage takes the built wheel from the builder stage and installs it.
# It only includes the necessary production dependencies, resulting in a smaller image.
FROM python:3.10-slim-buster

# Set working directory
WORKDIR /app

# System dependencies required by scapy (like tcpdump)
RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

# Copy the built wheel from the builder stage
COPY --from=builder /app/wheels /wheels
COPY pyproject.toml ./

# Install the wheel using pip
# This installs the package and its production dependencies
RUN pip install --no-cache /wheels/*

# Set the entrypoint for the container
# This will run the pysniffer command when the container starts
ENTRYPOINT ["pysniffer"]

# Default command can be empty or set to --help
CMD ["--help"]
