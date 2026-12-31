---
name: cloud-takeover
tags: [cloud, subdomain-takeover, s3, bucket, imds, metadata, ssrf, dns, cname, azure, gcp]
---

# Cloud & subdomain takeover

Cloud estates leak through dangling DNS, world-readable storage, and metadata
services reachable by SSRF. Each is a concrete, provable finding - and each
has a clear "prove, don't abuse" line.

## Subdomain takeover

A CNAME/record pointing at a decommissioned cloud resource you can re-claim:
1. From [[subdomain-recon]], find names whose DNS points at a provider
   (S3 website, GitHub Pages, Heroku, Azure, Fastly, etc.) but returns the
   provider's "no such bucket/app" fingerprint.
2. Confirm the dangling target is actually claimable (the fingerprint matches
   a known takeover signature). The `takeover` v1 module sweeps these.
3. **Proof without full takeover**: where the program allows, claim the
   resource and serve a single harmless marker page at a unique path. If
   claiming could disrupt, STOP at the fingerprint + unregistered-resource
   evidence and report that - do not squat a resource you cannot cleanly
   release.

## Open / misconfigured storage

- Bucket names leak in JS, HTML and [[secrets-exposure]] source. Test
  `s3://<name>` / the HTTPS endpoint for public `list`, `read`, and (worst)
  `write`.
- Prove READ with one non-sensitive object listing/fetch; prove WRITE by
  creating one uniquely-named harmless object, then delete it. Never download
  or alter real data - the listing or the one marker object is the evidence
  ([[bug-bounty-platforms]] safe-harbor).

## Cloud metadata via SSRF (IMDS)

When you have an SSRF ([[ssrf]]) that reaches the instance metadata service:
- AWS IMDSv1: `http://169.254.169.254/latest/meta-data/...` and
  `.../iam/security-credentials/<role>`; GCP/Azure have their own paths with a
  required header.
- **Proof, not pivot**: retrieve ONE metadata field (the role name, the
  instance id) to prove reach. Do NOT exfiltrate the credentials or use them
  against the account - that crosses from proof into intrusion. State that
  temporary credentials were reachable and that you did not use them.

## Reporting

Bind the evidence (the takeover fingerprint, the bucket ACL/listing, the one
metadata response) and quote it ([[finding-evidence]]). State impact precisely:
"subdomain serves attacker content", "bucket world-writable", "instance
credentials reachable via SSRF (not exercised)". IMDS reach via SSRF is
typically High/Critical even when you stop at proof.
