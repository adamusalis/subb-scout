import asyncio
import aiohttp
import json
import os
import sys
from core.scanner import Scanner

# Terminal Colors for a professional Cybersecurity UI
G = '\033[92m'  # Green (Success)
R = '\033[91m'  # Red (Danger/Risk)
Y = '\033[93m'  # Yellow (Warning)
B = '\033[94m'  # Blue (Info)
C = '\033[0m'   # Reset

async def run_tool(domain, wordlist_path):
    # Ensure the output directory exists for our JSON evidence
    os.makedirs("data/scans", exist_ok=True)
   
    if not os.path.exists(wordlist_path):
        print(f"{R}[!] Error: Wordlist file not found at {wordlist_path}{C}")
        return

    print(f"\n{B}[*] Initializing Sub-Scout V2.5 (Vulnerability-Aware Engine){C}")
    print(f"{B}[*] Target Domain: {Y}{domain}{C}")
   
    # Initialize the scanner engine
    engine = Scanner(domain, wordlist_path)
   
    # Step 1: DNS Wildcard Detection
    print(f"{B}[*] Checking for Wildcard DNS records...{C}")
    await engine.setup()
    if engine.wildcards:
        print(f"{Y}[!] Caution: Wildcard detected at {list(engine.wildcards)}{C}")

    # Step 2: Loading Subdomains
    with open(wordlist_path, 'r') as f:
        subs = [line.strip() for line in f if line.strip()]
   
    print(f"{B}[*] Loaded {len(subs)} subdomains. Launching Asynchronous Probes...{C}")

    # Step 3: Execution of the Asynchronous Scan
    async with aiohttp.ClientSession() as session:
        tasks = [engine.probe(session, s) for s in subs]
        results = await asyncio.gather(*tasks)
       
        # Filter results to keep only active assets
        valid_results = [r for r in results if r]

    # Step 4: Data Persistence (JSON Report)
    output_file = f"data/scans/{domain}_report.json"
    with open(output_file, 'w') as f:
        json.dump(valid_results, f, indent=4)

    # --- STEP 5: THE SECURITY INTELLIGENCE SUMMARY (DEFENSE VIEW) ---
    print(f"\n{Y}================ SECURITY INTELLIGENCE REPORT ================{C}")
   
    if not valid_results:
        print(f"{R}[!] No active subdomains discovered.{C}")
   
    for res in valid_results:
        print(f"\n{G}[+] ASSET DISCOVERED: {res['subdomain']}{C}")
        print(f"    IP Addresses: {res['ips']}")
        print(f"    Web Server: {res['server']} (Status: {res['status']})")
       
        # Display Web-layer vulnerabilities (Headers)
        for v in res.get('web_vulnerabilities', []):
            print(f"    {R}[!] WEB RISK: {v['risk']} | {v['cve']}{C}")
            print(f"    {R}    Info: {v['desc']}{C}")

        # Display Port-layer vulnerabilities (Banners)
        for p in res.get('open_ports', []):
            # Clean up the banner string for the terminal
            clean_banner = p['version'].replace('\n', ' ').replace('\r', '')
            short_banner = (clean_banner[:60] + '...') if len(clean_banner) > 60 else clean_banner
           
            print(f"    - Port {p['port']} ({p['service']}): {Y}{short_banner}{C}")
           
            # Print Red Flags for Service Risks
            for v in p.get('vulnerabilities', []):
                print(f"      {R}[!] SERVICE RISK: {v['risk']} | {v['cve']}{C}")
                print(f"      {R}    Info: {v['desc']}{C}")

    print(f"\n{G}[+] SCAN COMPLETE: {len(valid_results)} assets mapped.{C}")
    print(f"{G}[+] Full evidence report: {B}{output_file}{C}\n")

if __name__ == "__main__":
    # Handle command line arguments for multi-domain testing
    if len(sys.argv) > 1:
        TARGET_DOMAIN = sys.argv[1]
    else:
        # Default target if no argument is provided
        TARGET_DOMAIN = "afit.edu.ng"
       
    WORDLIST = "data/wordlists/subs.txt"
   
    try:
        asyncio.run(run_tool(TARGET_DOMAIN, WORDLIST))
    except KeyboardInterrupt:
        print(f"\n{R}[!] User Abort Detected. Exiting gracefully...{C}")
        sys.exit()
