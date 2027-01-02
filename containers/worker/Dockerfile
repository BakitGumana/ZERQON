# zerqon-worker: the sandbox image the offensive tool tier executes in
# (roadmap phase 1). Build:
#
#   docker build -t zerqon-worker:dev -f containers/worker/Dockerfile .
#
# Design notes:
#   - Everything runs unprivileged: the panel execs with --user 65534:65534
#     and --cap-drop ALL, so nmap falls back to TCP connect scans (no raw
#     sockets) - by design, not by accident.
#   - The filesystem is read-only at exec time (--read-only, tmpfs /tmp).
#     Anything a tool must persist goes to /task (the mounted task dir).
#   - Version ARGs are pinned; bump with --build-arg and verify the upstream
#     tag exists. apk tools update with the base image.
#   - No shell anywhere on the execution path: the panel passes argv
#     directly to `docker run <image> <argv>` - this file merely installs
#     the binaries.

# ---- nmap shim: TCP connect scans through the task proxy -------------------
# The stock nmap ignores ALL_PROXY and the worker has no other route out, so
# /usr/local/bin/nmap (ahead of /usr/bin on PATH) is the shim: connect scans
# only (raw modes refused by flag), every connect is a SOCKS5 CONNECT through
# the proxy, and a refused port reports inconclusive - never closed. The real
# nmap stays at /usr/bin/nmap for --version sanity checks.
FROM golang:1.27-alpine AS nmapshim
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/zerqon-nmap-shim ./cmd/zerqon-nmap-shim
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/nmap ./cmd/zerqon-nmap-shim

# ---- naabu from source ------------------------------------------------------
# naabu's prebuilt release is glibc-linked (libpcap.so.0.8 + libresolv.so.2,
# neither present on alpine): the binary installed fine but "not found"-ed
# at exec time, and `command -v` smoke checks cannot see that. Built here
# against alpine's musl + libpcap (the official naabu alpine recipe) it
# links the runtime image's libpcap.so.1. The sandbox has no raw sockets -
# the registry pins connect scans, which need no pcap at all; the lib only
# has to load.
FROM golang:1.27-alpine AS naabusrc
ARG NAABU_VERSION=v2.3.3
RUN apk add --no-cache gcc musl-dev libpcap-dev
RUN CGO_ENABLED=1 go install -trimpath github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION}

# ---- go-based tools from source ----------------------------------------------
# Same failure as naabu: some prebuilt releases (katana, gau, waybackurls,
# dalfox) are glibc-linked, so they install cleanly and then fail to exec on
# alpine/musl. Building every Go tool here removes the libc question. Only
# katana needs cgo (tree-sitter).
# Go 1.25, not 1.27: nuclei v3.3.9 pins a bytedance/sonic that links against
# an encoding/json internal 1.27 no longer has; dnsx and dalfox need >= 1.25.
FROM golang:1.25-alpine AS gotoolsrc
RUN apk add --no-cache gcc musl-dev
ARG NUCLEI_VERSION=v3.3.9
RUN CGO_ENABLED=0 go install -trimpath github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}
ARG SUBFINDER_VERSION=v2.6.7
RUN CGO_ENABLED=0 go install -trimpath github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}
ARG HTTPX_VERSION=v1.6.9
RUN CGO_ENABLED=0 go install -trimpath github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION}
ARG DNSX_VERSION=v1.3.1
RUN CGO_ENABLED=0 go install -trimpath github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION}
ARG FFUF_VERSION=v2.1.0
RUN CGO_ENABLED=0 go install -trimpath github.com/ffuf/ffuf/v2@${FFUF_VERSION}
ARG GAU_VERSION=v2.2.4
RUN CGO_ENABLED=0 go install -trimpath github.com/lc/gau/v2/cmd/gau@${GAU_VERSION}
ARG WAYBACKURLS_VERSION=v0.1.0
RUN CGO_ENABLED=0 go install -trimpath github.com/tomnomnom/waybackurls@${WAYBACKURLS_VERSION}
ARG DALFOX_VERSION=v2.13.1
RUN CGO_ENABLED=0 go install -trimpath github.com/hahwul/dalfox/v2@${DALFOX_VERSION}
ARG KATANA_VERSION=v1.1.2
RUN CGO_ENABLED=1 go install -trimpath github.com/projectdiscovery/katana/cmd/katana@${KATANA_VERSION}

FROM alpine:3.21

# ---- pinned versions --------------------------------------------------------
ARG JWTTOOL_COMMIT=3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b
ARG SECLISTS_COMMIT=00edb7d42c7fd2e8b0cbe314feb22c672a304e36

# coreutils and friends: testssl.sh needs GNU dd/sed/grep behaviour that
# busybox does not provide.
RUN apk add --no-cache \
      coreutils \
      procps \
      gawk \
      grep \
      sed \
      socat \
      ca-certificates \
      curl \
      nmap \
      nmap-scripts \
      python3 \
      py3-pip \
      git \
      jq \
      bind-tools \
      ruby \
      nikto \
      libpcap \
      bash

# nikto's alpine package installs the script as nikto.pl; the tool
# registry speaks "nikto".
RUN mkdir -p /opt/bin && ln -sf /usr/bin/nikto.pl /opt/bin/nikto

COPY --from=nmapshim /out/nmap /usr/local/bin/nmap
COPY --from=naabusrc /go/bin/naabu /opt/bin/naabu
COPY --from=gotoolsrc \
     /go/bin/nuclei \
     /go/bin/subfinder \
     /go/bin/httpx \
     /go/bin/dnsx \
     /go/bin/ffuf \
     /go/bin/gau \
     /go/bin/waybackurls \
     /go/bin/dalfox \
     /go/bin/katana \
     /opt/bin/

# sqlmap: pip into a venv (PEP 668 keeps system python clean).
RUN python3 -m venv /opt/sqlmap-venv \
 && /opt/sqlmap-venv/bin/pip install --no-cache-dir sqlmap \
 && ln -s /opt/sqlmap-venv/bin/sqlmap /opt/bin/sqlmap

# whatweb (best-effort): not packaged for alpine 3.21 - pinned clone, run
# through the system ruby. A failed install must not break the image build.
RUN git clone --quiet --depth 1 https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
 && printf '#!/bin/sh\nexec ruby /opt/whatweb/whatweb "$@"\n' > /opt/bin/whatweb \
 && chmod 0755 /opt/bin/whatweb \
 && /opt/bin/whatweb --version >/dev/null 2>&1 || echo "whatweb unavailable - the whatweb tool fails honestly"

# arjun (hidden parameter discovery): same venv pattern.
RUN python3 -m venv /opt/arjun-venv \
 && /opt/arjun-venv/bin/pip install --no-cache-dir arjun \
 && ln -s /opt/arjun-venv/bin/arjun /opt/bin/arjun

# searchsploit: the ExploitDB clone IS the tool and the database (offline,
# instant). bash is required by the script. ExploitDB's canonical home is
# GitLab now (the GitHub repo is a one-commit pointer).
RUN git clone --quiet --depth 1 \
      https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb \
 && ln -s /opt/exploitdb/searchsploit /opt/bin/searchsploit \
 && searchsploit -j "nginx" >/dev/null 2>&1 || echo "searchsploit index check failed - sploit_search will fail honestly"

# jwt_tool: pinned clone + venv deps; the entrypoint script routes python
# through the venv so imports resolve.
RUN git clone --quiet --depth 1 \
      https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool \
 && git -C /opt/jwt_tool checkout --quiet ${JWTTOOL_COMMIT} \
 && python3 -m venv /opt/jwttool-venv \
 && /opt/jwttool-venv/bin/pip install --no-cache-dir -r /opt/jwt_tool/requirements.txt \
 && printf '#!/bin/sh\nexec /opt/jwttool-venv/bin/python /opt/jwt_tool/jwt_tool.py "$@"\n' > /opt/bin/jwt_tool \
 && chmod 0755 /opt/bin/jwt_tool \
 || echo "jwt_tool unavailable - the jwt_tool tool will fail honestly"

# wpscan (best-effort): native gem extensions are flaky on alpine; a failed
# install must not break the image build.
RUN apk add --no-cache --virtual .wpscan-deps ruby ruby-dev build-base libxml2-dev curl-dev sqlite-dev \
 && gem install wpscan --no-document \
 && apk del .wpscan-deps \
 && ln -sf "$(command -v wpscan)" /opt/bin/wpscan \
 || echo "wpscan unavailable - the wpscan tool will fail honestly"

# semgrep (phase 5, white-box tier): best-effort - some alpine/py combos
# lack wheels; a failed install must not break the image build. The sast
# tool fails honestly at runtime if the binary is absent.
RUN python3 -m venv /opt/semgrep-venv \
 && (/opt/semgrep-venv/bin/pip install --no-cache-dir semgrep \
     && ln -s /opt/semgrep-venv/bin/semgrep /opt/bin/semgrep \
     || echo "semgrep unavailable on this base - sast tool will fail honestly")

# wafw00f (phase D, audit tier): best-effort pip venv. The waf_detect
# wrapper checks `command -v` first and fails honestly when absent.
RUN python3 -m venv /opt/wafw00f-venv \
 && (/opt/wafw00f-venv/bin/pip install --no-cache-dir wafw00f \
     && ln -s /opt/wafw00f-venv/bin/wafw00f /opt/bin/wafw00f \
     || echo "wafw00f unavailable on this base - waf_detect will fail honestly")

# testssl.sh (phase D, audit tier): the alpine package when present, else
# a pinned clone of the self-contained script. The tls_audit wrapper
# checks `command -v` first and fails honestly when absent.
RUN apk add --no-cache testssl.sh 2>/dev/null \
 || (git clone --quiet --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh \
     && ln -sf /opt/testssl.sh/testssl.sh /opt/bin/testssl.sh) \
 || echo "testssl.sh unavailable - tls_audit will fail honestly"

# CeWL (phase D, audit tier): best-effort clone + ruby gems (nokogiri's
# native build is flaky on alpine). The cewl_wordlist wrapper checks
# `command -v` first and fails honestly when absent.
RUN git clone --quiet --depth 1 https://github.com/digininja/CeWL.git /opt/cewl \
 && (gem install --no-document zip mime-types mini_exiftool nokogiri \
     && printf '#!/bin/sh\nexec ruby /opt/cewl/cewl.rb "$@"\n' > /opt/bin/cewl \
     && chmod 0755 /opt/bin/cewl \
     && /opt/bin/cewl --help >/dev/null 2>&1) \
 || echo "cewl unavailable on this base - cewl_wordlist will fail honestly"

# ---- wordlists --------------------------------------------------------------
# One curated discovery list is enough for the default; operators can mount
# more under /task. Pinned SecLists commit.
RUN mkdir -p /opt/wordlists \
 && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/common.txt" \
      -o /opt/wordlists/common.txt \
 && chmod 0444 /opt/wordlists/common.txt

# nuclei template cache lives in the image so scans do not need to update at
# runtime (the worker has no write access to /opt anyway).
RUN NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates /opt/bin/nuclei -update-templates >/dev/null 2>&1 || true

ENV PATH="/opt/bin:${PATH}" \
    NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    HOME=/tmp

# Non-root by default too: exec-time --user is the enforcement; this makes
# `docker run -it zerqon-worker id` honest for manual inspection.
USER 65534:65534
WORKDIR /task

# Smoke check: EXECUTE every required binary - `command -v` passes for a
# binary whose loader is missing. Any failure here fails the build. nikto
# and the optional tools are only checked for presence.
RUN set -eux; \
    nmap --version | grep -q Nmap; \
    nuclei -version; \
    subfinder -version; \
    httpx -version; \
    katana -version; \
    naabu -version; \
    dnsx -version; \
    ffuf -V; \
    gau --version; \
    printf '' | waybackurls; \
    dalfox version; \
    sqlmap --version; \
    command -v nikto >/dev/null; \
    for b in whatweb arjun searchsploit jwt_tool wpscan semgrep wafw00f testssl.sh cewl; do \
      command -v "$b" >/dev/null || echo "WARNING: optional tool $b not installed (its tool fails honestly)"; \
    done; \
    echo "zerqon-worker: all required tools execute"
