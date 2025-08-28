# PySniffer

PySniffer is a powerful and lightweight network packet sniffer built with Python, Scapy, and Rich. It provides a clean, readable, and real-time view of network traffic on a specified interface, with support for BPF filters.

The project is structured as a standard Python package, is easily installable, and includes a full suite of tools for development, testing, and containerization.

## Features

- **Real-time Packet Capture**: View packets as they are captured on the network.
- **Rich Formatting**: Beautifully formatted and color-coded output in the terminal.
- **Cross-Platform**: Runs on Linux, macOS, and Windows.
- **BPF Filtering**: Use standard BPF syntax to filter for specific traffic.
- **Save to PCAP**: Save captured packets to a `.pcap` file for offline analysis.
- **Easy to Use**: Simple command-line interface.
- **Containerized**: Includes `Dockerfile` and `docker-compose.yml` for easy deployment.
- **Well-Tested**: Unit tests to ensure reliability.

### Supported Protocols

`pysniffer` can parse and display information for the following protocols:

- ARP
- TCP (with flags)
- UDP
- ICMP
- DNS
- HTTP

## Installation

You can install `pysniffer` directly from the source code.

```bash
git clone https://github.com/ThoughtParameters/pysniffer.git
cd pysniffer
pip install .
```

After installation, the pysniffer command will be available in your shell.UsageNote: You must run pysniffer with root/administrator privileges to access network interfaces.Basic UsageTo start sniffing on the default interface with no filters:

```bash
sudo pysniffer
```

**Advanced Usage**:

```bash
# Sniff on a specific interface (e.g., eth0)
sudo pysniffer -i eth0
```

```bash
# Sniff for TCP traffic on port 443
sudo pysniffer -f "tcp and port 443"
```

```bash
# Capture exactly 50 packets and then stop
sudo pysniffer -c 50
```

```bash
# Save captured packets to a file
sudo pysniffer -s capture.pcap

# Combine all options
sudo pysniffer -i wlan0 -f "udp and port 53" -c 100 -s capture.pcap
```

Press Ctrl+C at any time to stop the sniffer.

## Development Setup

The following steps will guide you through setting up a development environment. We use a Makefile to simplify common tasks.1. Clone the Repository

1. Clone the Repository

    ```bash
    git clone https://github.com/ThoughtParameters/pysniffer.git
    cd pysniffer
    ```

2. Create Virtual Environment

    This command will create a Python virtual environment in the .venv/ directory.
  
    ```bash
    make venv
    ```

3. Install Dependencies

    This will install all production and development dependencies (pytest, black, flake8, etc.) into the virtual environment.

    ```bash
    make install-dev
    ```

Now your development environment is ready!

## Development Commands (via Makefile)

**Run Linters**: Check code style and for potential errors.

```bash
make lint
```

**Format Code**: Automatically format the code with black and isort.

```bash
make format
```

**Run Tests**: Run the unit tests with pytest and generate a coverage report.

```bash
make test
```

**Run the Application**: Execute the sniffer from your local environment.

```bash
# Activate the virtual environment first
source .venv/bin/activate
# Run with sudo to grant network permissions
sudo .venv/bin/python -m pysniffer --help
```

**Clean Up**: Remove the virtual environment and other temporary files.

```bash
make clean
```

### Docker & Docker Compose

You can also build and run pysniffer using Docker. This is a great way to run the application in an isolated environment.

Using Docker build the Image:

```bash
make docker-build
```

Alternatively, you can run:

```bash
docker build -t pysniffer:latest .
```

#### Run the Container

The --net=host flag is required for the container to access your host machine's network interfaces.

```bash
make docker-run
```

This will run the sniffer with the default options.

To pass arguments:

```bash
docker run --rm -it --net=host pysniffer:latest -i eth0 -f "icmp"
```

#### Using Docker Compose

Docker Compose simplifies the process of running the container with the correct settings.

**Start the Service**: This will build the image (if it doesn't exist) and start the container.

```bash
make docker-compose-up
```

**Run with Custom Arguments**: To run the sniffer with custom arguments using Docker Compose, you can use docker-compose.

```bash
docker-compose run --rm pysniffer -i any -f "tcp"
```

The --rm flag ensures the container is removed after it exits.

**Stop the Service**: If you started a long-running process with up, you can stop it.

```bash
make docker-compose-down
```

## Project Structure

```bash
pysniffer/
├── .github/              # GitHub Actions Workflows
├── .gitignore            # Files to ignore in git
├── docker-compose.yml    # Docker Compose configuration
├── Dockerfile            # Docker configuration
├── Makefile              # Automation script for development tasks
├── pyproject.toml        # Project metadata and dependencies (PEP 621)
├── README.md             # This file
├── requirements.txt      # Production dependencies list
├── dev-requirements.txt  # Development dependencies list
├── src/
│   └── pysniffer/
│       ├── __init__.py
│       ├── __main__.py   # Command-line entry point
│       └── sniffer.py    # Core sniffer logic
└── tests/
    └── test_sniffer.py   # Unit tests
```