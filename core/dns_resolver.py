import dns.asyncresolver

import dns.asyncresolver

async def resolve_subdomain(target, nameservers=['8.8.8.8', '1.1.1.1']):
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = nameservers
    resolver.timeout = 1.0
    resolver.lifetime = 1.0
    try:
        answers = await resolver.resolve(target, 'A')
        return [str(rdata) for rdata in answers]
    except:
        return None
