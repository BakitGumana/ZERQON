---
name: misconfig-defaults
tags: [misconfiguration, default-credentials, admin-panel, directory-listing, debug, exposed-service, dashboard]
---

# Security misconfiguration & default credentials

The unglamorous, high-hit class: things left open, default, or verbose.
Scanners surface leads ([[nuclei-scan]], [[content-discovery]]); your job is
to confirm the exposure means something and prove it without abusing access.

## Exposed admin panels & dashboards

- Find them via [[content-discovery]]: `/admin`, `/manager/html` (Tomcat),
  `/wp-admin`, `/.git` (→ [[secrets-exposure]]), Jenkins, Grafana, Kibana,
  Actuator, Prometheus, phpMyAdmin, RabbitMQ, Kubernetes dashboards.
- A panel reachable without auth that exposes data or actions is the finding.
  A login page alone is not - unless it takes default creds (below).

## Default / weak credentials

- Try the product's documented defaults ONCE each (admin/admin,
  admin/password, product-specific pairs) - a small, known set, not a
  brute-force (safe mode blocks volumetric attempts, and the program's rules
  forbid floods). Baseline a wrong login so you can tell a real success from a
  generic 200.
- A successful default login is High+ when it reaches admin - but stop at the
  first authenticated page that proves access; do not change settings, create
  users, or browse real data ([[bug-bounty-platforms]] safe-harbor).

## Verbose & debug exposure

- Directory listing enabled (index of `/uploads`, `/backup`).
- Debug/stack traces, `phpinfo()`, `/actuator/env`, `/actuator/heapdump`,
  `.DS_Store`, source maps (`.js.map`) that reveal code/paths/secrets
  (→ [[secrets-exposure]]).
- Overly verbose errors that leak internal hostnames, versions, SQL.

## Known-version / CVE leads

A version banner is a lead, not a finding - hand it to [[cve-triage]] to
reproduce the actual vulnerability rather than reporting "runs vulnerable
version X".

## Reporting

Bind the request proving the exposure and quote the telltale line (the admin
page content, the directory index, the debug dump) ([[finding-evidence]]).
Severity follows what the misconfiguration actually exposes - an open admin
action or default-cred admin login is High; a directory listing of public
assets is Low. Say what you deliberately did NOT touch after proving access.
