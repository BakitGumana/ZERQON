---
name: worker-tools
tags: [tools, nmap, nuclei, ffuf, sqlmap, httpx, subfinder, katana, worker, wordlists]
---

# Worker tool reference

Command-shaped tools take a raw argv array; execution happens in the
zerqon-worker container. Filesystem: read-only except `/tmp` (tmpfs) and
`/task` (this run's directory — scripts, wordlists you create, sqlmap
sessions).

## port_scan — nmap

- `["nmap","-Pn","--open","-T3","<host>"]` — connect scans only (no raw
  sockets in the worker), so `-sS` is unavailable; do not try it.
- `-p 80,443,8000-8100` for a list; `--top-ports 100` for breadth.
- `-sV --version-light` for service banners on interesting ports.
- Output is plain text; huge scans belong on one host at a time.

## vuln_scan — nuclei

- `["nuclei","-u","<url>","-nc","-silent","-severity","medium,high,critical"]`
- Narrow by `-tags cve,tech` when the fingerprint is known.
- Templates live under /opt/nuclei-templates; custom template files you
  write must go in /task and be passed with `-t /task/x.yaml`.
- Runs many requests; budget accordingly.

## dir_fuzz — ffuf

- `["ffuf","-u","<url>/FUZZ","-w","/opt/wordlists/common.txt","-mc","200,204,301,302,307,401,403"]`
- Extensions: `-e .php,.bak,.txt`
- Filter noise: `-fs <size>` after you see the dominant soft-404 size.
- Other wordlists may exist in the image; `ls /opt/wordlists` via bash.

## http_probe / sub_enum

- `["httpx","-u","<url>","-silent"]` — cheap liveness + title + tech.
- `["subfinder","-d","<domain>","-silent"]` — passive, DNS only.

## sqli — sqlmap

- See the sqli playbook. Sessions persist in /task.

## bash — the general escape hatch

- `["bash"...]` is misleading: there is NO shell — the argv runs directly.
- `["python3","/task/script.py"]` for custom PoCs you wrote with the files
  tool. Python3 is in the image; requests/urllib are available offline.
- No interactive tools, no pipes-with-shells — argv only.

## Politeness

These tools hit the target for real. Rate matters more than speed; a
blocked/WAF'd target is a signal to slow down and switch technique, not to
escalate volume.
