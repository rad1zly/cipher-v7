FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8

RUN apt-get update && apt-get install -y \
    python3 \
    python3-minimal \
    python3-pip \
    util-linux \
    ca-certificates \
    && pip3 install numpy \
    && rm -rf /var/lib/apt/lists/*

# Layout
RUN mkdir -p /app /opt/backup /var/run/backup /var/log/backup /opt/oracle

COPY scripts/generate_backup.py /opt/oracle/generate_backup.py
COPY scripts/oracle_service.py /opt/oracle/oracle_service.py
COPY entrypoint.sh /opt/entrypoint.sh
COPY files/encrypted.bin /opt/backup/encrypted.bin
COPY files/state.b64 /opt/backup/state.b64
COPY files/legacy_cipher.c /opt/oracle/legacy_cipher.c
COPY files/build_notes.txt /opt/oracle/build_notes.txt

# Permissions
RUN chmod 555 /opt/entrypoint.sh \
    && chmod 555 /opt/oracle/generate_backup.py /opt/oracle/oracle_service.py \
    && chmod 644 /opt/backup/encrypted.bin \
    && chown root:root /opt/backup/encrypted.bin \
    && chown root:root /opt/backup/state.b64 \
    && chmod 400 /opt/backup/state.b64 \
    && chmod 444 /opt/oracle/legacy_cipher.c /opt/oracle/build_notes.txt \
    && chown -R root:root /opt/oracle

# Workdir
RUN chmod 755 /app && chown root:root /app

# Socket dir: root-owned, sticky, backup group can write
RUN chown root:backup /var/run/backup && chmod 1770 /var/run/backup

# Log dir
RUN chown root:root /var/log/backup && chmod 700 /var/log/backup

# Users
RUN groupadd --system --gid 1001 backup 2>/dev/null || true \
    && useradd --system --uid 1002 --gid backup --no-create-home --shell /bin/bash analyst \
    && usermod -aG backup analyst

CMD ["/opt/entrypoint.sh"]
