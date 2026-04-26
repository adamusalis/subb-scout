VULN_DB = {
    "OpenSSH_7.4": {
        "risk": "High",
        "cve": "CVE-2016-10012, CVE-2017-15906",
        "desc": "Possible privilege escalation and directory traversal in older OpenSSH versions."
    },
    "Pure-FTPd": {
        "risk": "Medium",
        "cve": "General Configuration",
        "desc": "Check for anonymous login or cleartext transmission if TLS is not enforced."
    },
    "5.7.43": { # MySQL version found in your scan
        "risk": "Medium",
        "cve": "CVE-2023-21912",
        "desc": "Potential unauthorized data access via specific SQL injection vectors."
    },
    "Apache": {
        "risk": "Low/Info",
        "cve": "N/A",
        "desc": "Ensure server tokens are minimized to prevent version disclosure."
    }
}

def get_suggestions(banner):
    suggestions = []
    for key, data in VULN_DB.items():
        if key.lower() in banner.lower():
            suggestions.append(data)
    return suggestions
