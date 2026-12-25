# zerqon-worker-heavy: the tier-3 exploitation image (kali base).
# Selected with ZERQON_WORKER_IMAGE=zerqon-worker-heavy:dev; every heavy
# tool call is ask-gated by the code-owned asklist, and tools from this
# image register ONLY when the env selects it. Build:
#
#   docker build -t zerqon-worker-heavy:dev -f containers/worker-heavy/Dockerfile .
#
# Design notes (same posture as containers/worker):
#   - The panel execs with --user 65534:65534 and --cap-drop ALL: no raw
#     sockets, no privilege escalation. Tools that need them (responder's
#     LLMNR sniffing) fail honestly - their catalog entries say so.
#   - Read-only root filesystem; persistence goes to /task.
#   - hashcat runs CPU-only here (no GPU passthrough): --show first, crack
#     slowly.
#   - metasploit is invoked non-interactively via msfconsole -q -x; there
#     are no interactive sessions in the sandbox.

FROM kalilinux/kali-rolling

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl jq git bash python3 python3-venv python3-pip \
      metasploit-framework netexec evil-winrm hydra hashcat john \
      responder chisel ligolo-ng python3-pwntools mitmproxy \
      python3-impacket impacket-scripts \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# impacket's tool scripts as real entry points (the kali package scatters
# them under /usr/share; the venv guarantees every *.py name is runnable).
RUN python3 -m venv /opt/impacket-venv \
 && /opt/impacket-venv/bin/pip install --no-cache-dir impacket \
 && for s in /opt/impacket-venv/bin/*.py; do ln -sf "$s" /usr/local/bin/; done \
 || echo "impacket venv failed - the impacket tool fails honestly"

# AD tier (phase D): certipy (AD CS) + bloodhound-python (attack-path
# data) in their own venv - pip resolves their shared dependencies
# (impacket versions can clash inside one venv). Best-effort: a failed
# install must not break the image build; the tools fail honestly.
RUN python3 -m venv /opt/ad-venv \
 && /opt/ad-venv/bin/pip install --no-cache-dir certipy-ad bloodhound-python \
 && for s in /opt/ad-venv/bin/certipy /opt/ad-venv/bin/bloodhound-python; do ln -sf "$s" /usr/local/bin/; done \
 || echo "AD tools unavailable - ad_certipy/ad_bloodhound fail honestly"

ENV HOME=/tmp

# Non-root by default too: exec-time --user is the enforcement; this makes
# `docker run -it zerqon-worker-heavy id` honest for manual inspection.
USER 65534:65534
WORKDIR /task

# Smoke check: the required tier-3 binaries must exist and be runnable.
# impacket is venv-based and warns instead of failing (honest degradation).
RUN set -eux; \
    for b in msfconsole msfvenom netexec evil-winrm hydra hashcat john responder chisel ligolo-proxy mitmproxy; do \
      command -v "$b" >/dev/null; \
    done; \
    command -v secretsdump.py >/dev/null || echo "WARNING: impacket scripts missing (the impacket tool fails honestly)"; \
    for b in certipy bloodhound-python; do \
      command -v "$b" >/dev/null || echo "WARNING: optional tool $b not installed (its tool fails honestly)"; \
    done; \
    echo "zerqon-worker-heavy: all tier-3 binaries present"
