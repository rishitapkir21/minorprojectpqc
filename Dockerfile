# Use a lightweight Linux base
FROM python:3.10-slim-bullseye

# 1. Install System Build Tools
RUN apt-get update && apt-get install -y \
    git cmake gcc ninja-build libssl-dev \
    python3-dev unzip xsltproc doxygen graphviz \
    && rm -rf /var/lib/apt/lists/*

# 2. Build liboqs (The C Library)
WORKDIR /root
RUN git clone --branch main --single-branch https://github.com/open-quantum-safe/liboqs.git
WORKDIR /root/liboqs/build
RUN cmake -GNinja -DBUILD_SHARED_LIBS=ON .. && ninja && ninja install
RUN ldconfig

# 3. Install Python Wrapper
WORKDIR /root
RUN git clone --branch main --single-branch https://github.com/open-quantum-safe/liboqs-python.git
WORKDIR /root/liboqs-python
RUN pip install .

# 4. Install Cryptography library
RUN pip install cryptography

# 5. Copy your application code into the container
WORKDIR /app
COPY . /app

# Default command (can be overridden)
CMD ["python3", "server.py"]
