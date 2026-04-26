SIGNATURES = {
    "GitHub": "There isn't a GitHub Pages site here.",
    "Amazon S3": "The specified bucket does not exist",
    "Heroku": "no-such-app",
    "Azure": "The-specified-resource-does-not-exist",
}

def identify_takeover(html):
    for service, sig in SIGNATURES.items():
        if sig.lower() in html.lower():
            return service
    return None
