import asyncio
import aiohttp
from core.dns_resolver import resolve_subdomain
from core.takeover import identify_takeover
from core.port_scanner import scan_ports
from core.advisor import get_suggestions # New Intelligence Module

class Scanner:
    def __init__(self, domain, wordlist_path):
        self.domain = domain
        self.wordlist = wordlist_path
        self.wildcards = set()

    async def setup(self):
        """Pre-scan check for wildcards to prevent false positives."""
        test_sub = f"wildcard-check-1337.{self.domain}"
        res = await resolve_subdomain(test_sub)
        if res:
            self.wildcards = set(res)

    async def probe(self, session, sub):
        target = f"{sub}.{self.domain}"
       
        # 1. Aggressive DNS check
        ips = await resolve_subdomain(target)
        if not ips or any(ip in self.wildcards for ip in ips):
            return None

        # 2. Port Scanning & Banner Grabbing
        open_services = await scan_ports(ips[0])
       
        # 3. Analyze discovered banners for known CVEs
        for port_info in open_services:
            port_info['vulnerabilities'] = get_suggestions(port_info['version'])

        result = {
            "subdomain": target,
            "ips": ips,
            "open_ports": open_services,
            "status": "No Web Service",
            "server": "Unknown",
            "takeover": "None",
            "web_vulnerabilities": []
        }

        # 4. HTTP Probing for Web Intel
        try:
            async with session.get(f"http://{target}", timeout=3) as resp:
                html = await resp.text()
                result["status"] = resp.status
                result["server"] = resp.headers.get('Server', 'Unknown')
                result["takeover"] = identify_takeover(html) or "None"
               
                # Analyze web server header for vulnerabilities
                result['web_vulnerabilities'] = get_suggestions(result['server'])
        except:
            pass
           
        return result
