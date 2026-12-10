FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IDA_INSTALL_DIR=/opt/ida \
    PATH=/opt/venv/bin:$PATH \
    IDAUSR=/root/.idapro

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv libpython3.11 ca-certificates libcurl4 libglib2.0-0 libfontconfig1 libx11-6 libxext6 libxrender1 libxcb1 libxkbcommon0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY ida-linux/installer.run /tmp/installer.run

RUN chmod +x /tmp/installer.run \
    && /tmp/installer.run --mode unattended --prefix /opt/ida --unattendedmodeui none --activate_idalib 0 \
    && rm -f /tmp/installer.run \
    && python3 -m venv /opt/venv

COPY ida-linux/libida.so ida-linux/libida32.so /opt/ida/
COPY ida-linux/idapro.hexlic /root/.idapro/idapro.hexlic
COPY pyproject.toml /app/
COPY ida_pro_agent /app/ida_pro_agent
COPY docker/ida-pro-agent.toml /app/ida-pro-agent.toml

RUN python3 -m pip install --no-cache-dir . \
    && python3 -m pip install --no-cache-dir https://codeload.github.com/mrexodia/ida-pro-mcp/zip/127f4da7aaad8a5eceee98b28a82f7387d22cb4f \
    && python3 -c "from ida_pro_mcp.installer import install_ida_plugin; install_ida_plugin(quiet=True)" \
    && /opt/ida/idapyswitch --force-path /usr/lib/x86_64-linux-gnu/libpython3.11.so.1.0 \
    && mkdir -p /data/idb /root/.idapro/plugins

COPY docker/initialize.py /tmp/initialize.py
RUN /opt/ida/idat -t -S/tmp/initialize.py

EXPOSE 8765
VOLUME ["/data"]
ENTRYPOINT ["python3", "-m", "ida_pro_agent", "--server", "--config", "/app/ida-pro-agent.toml"]
