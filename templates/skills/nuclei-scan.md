---
name: nuclei-scan
tags: [nuclei, templates, vuln-scan, vuln_scan, ingest, scan]
---

# Template scanning with nuclei

`vuln_scan` runs nuclei inside the sandbox with baked templates. It is a
BREADTH tool: use it to sweep, then verify what it claims before reporting.

## Running it well

- Scope it: `["nuclei","-u","<url>","-nc","-silent"]` for one target;
  `-l /task/urls.txt` for a list you discovered (write the list with the
  `files` tool first).
- Default severity floor is everything; for a first pass add
  `-severity critical,high,medium` so the low-noise tail doesn't bury the
  signal, then re-run `-severity low,info` only on endpoints you already
  suspect.
- `-rl 10` if the target shows 429s; `-timeout 8` on slow hosts.
- Output to a file (`-o /task/nuclei.jsonl -jsonl`) - never trust stdout
  alone.

## From output to campaign findings

```
ingest_scan_output {"path":"/task/nuclei.jsonl","format":"nuclei"}
```

That converts every hit into a candidate finding through the program-owned
sink (fingerprint, dedup, verdict are computed there - the tool's severity
is a proposal, not a verdict). Hosts and matched URLs become assets.

## Verify before you trust

nuclei templates match by pattern; the verification engine expects you to
confirm:

1. Pick the hit's URL, re-send the template's actual request shape with the
   `http` tool (the templates live in the image; read the relevant YAML if
   unsure what it sends).
2. Capture the distinguishing response (the magic string, the header, the
   differential) with `bind_finding_traffic` + a verbatim quote.
3. A hit you cannot reproduce becomes a `record_fact` note, not a finding.

## Reporting

One finding per distinct template+host. The ingest step dedups for you;
your evidence quote is what upgrades it from a scanner line to proof.
