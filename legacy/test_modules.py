import asyncio
from roastmywebsite.core.models import Asset
from roastmywebsite.core.engine import ModuleContext
from roastmywebsite.core.events import EventBus
from roastmywebsite.core.http import HttpClient
from roastmywebsite.core.scope import scope_for_target
from roastmywebsite.config import ScanSettings

# Skip modules that need external tools or are too slow
SKIP = {"nuclei", "browser", "dom_xss", "oob", "dns_oob", "auth"}

MODULES = [
    "dns", "subdomains", "ct", "wayback", "tech", "ports", "crawl", "js", "secrets",
    "headers", "exposed_files", "tls", "cve", "templates", "injection",
    "xss", "ssrf", "idor", "api", "cloud", "email_security",
]

async def test_module(name):
    settings = ScanSettings()
    scope = scope_for_target('example.com', None)
    scope.rate_limit = settings.rate_limit
    scope.max_requests = settings.max_requests
    bus = EventBus()
    async with HttpClient(rate_limit=settings.rate_limit, timeout=settings.timeout) as http:
        ctx = ModuleContext(target='example.com', mode='safe', settings=settings, scope=scope, http=http, event_bus=bus)
        import importlib
        if name in ("dns", "subdomains", "ct", "wayback", "tech", "ports", "crawl", "js", "secrets"):
            mod = importlib.import_module(f"roastmywebsite.recon.{name}")
        else:
            mod = importlib.import_module(f"roastmywebsite.vuln.{name}")
        try:
            await mod.run(ctx)
            status = "OK"
        except Exception as e:
            status = f"ERROR: {type(e).__name__}: {str(e)[:60]}"
        return name, status, len(ctx.assets), len(ctx.findings)

async def main():
    for name in MODULES:
        name_result, status, assets, findings = await test_module(name)
        print(f"{name_result:20s} | {status:8s} | assets={assets:4d} | findings={findings:3d}", flush=True)

asyncio.run(main())