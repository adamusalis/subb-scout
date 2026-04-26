import asyncio

# Ports commonly targeted in offensive recon
COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 443: "HTTPS", 3306: "MySQL"}

async def grab_banner(reader, writer):
    """Attempts to read the service identification string."""
    try:
        # Wait for the service to speak first (common for SSH/FTP)
        banner = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        return banner.decode('utf-8', errors='ignore').strip()
    except:
        return "No Banner"

async def check_port(ip, port):
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=1.5)
       
        # New: Attempt to grab the banner
        banner = await grab_banner(reader, writer)
       
        writer.close()
        await writer.wait_closed()
       
        service_name = COMMON_PORTS.get(port, str(port))
        return {"port": port, "service": service_name, "version": banner}
    except:
        return None

async def scan_ports(ip):
    # Scanning common ports for banners
    tasks = [check_port(ip, port) for port in COMMON_PORTS.keys()]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r]
