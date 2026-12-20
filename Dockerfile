FROM python:3.12-slim

LABEL org.opencontainers.image.title="DatumLatch" \
      org.opencontainers.image.url="https://datumlatch.dev" \
      org.opencontainers.image.source="https://github.com/Aiman003516/datumlatch" \
      org.opencontainers.image.version="0.4.0" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Open-source air-gapped ROS 2 system-contract verifier (DDS QoS, Launch/YAML, URDF/Xacro, ros2_control, Migration, SPDX 2.3 SBOM)."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY datumlatch ./datumlatch

RUN pip install --no-cache-dir \
    "typer==0.27.0" \
    "rich==15.0.0" \
    "PyYAML==6.0.3" \
    "tree-sitter==0.27.0" \
    "tree-sitter-cpp==0.23.4" && \
    pip install --no-cache-dir --no-deps . && \
    groupadd --system datumlatch && \
    useradd --system --gid datumlatch --home-dir /tmp --no-create-home datumlatch

USER datumlatch

ENTRYPOINT ["datumlatch"]
CMD ["--help"]
