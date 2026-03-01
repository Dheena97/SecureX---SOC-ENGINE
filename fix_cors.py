import re

with open("app.js", "r", encoding="utf-8") as f:
    text = f.read()

# Get the block of code for runOsintLookup
start_idx = text.find("async function runOsintLookup() {")
end_idx = text.find("}\n\n// ============================================\n// NAVIGATION", start_idx)

if start_idx != -1 and end_idx != -1:
    block = text[start_idx:end_idx]
    
    # Insert the proxy helper
    block = block.replace("async function runOsintLookup() {", "async function runOsintLookup() {\n    const proxied = (url) => 'https://corsproxy.io/?' + encodeURIComponent(url);")
    
    # Replace the fetch calls
    block = block.replace("fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(query)}&maxAgeInDays=90`", "fetch(proxied(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(query)}&maxAgeInDays=90`)")
    block = block.replace("fetch(endpoint", "fetch(proxied(endpoint)")
    block = block.replace("fetch(`https://api.shodan.io/shodan/host/${encodeURIComponent(query)}?key=${key}`)", "fetch(proxied(`https://api.shodan.io/shodan/host/${encodeURIComponent(query)}?key=${key}`))")
    block = block.replace("fetch(`https://api.greynoise.io/v3/community/${encodeURIComponent(query)}`", "fetch(proxied(`https://api.greynoise.io/v3/community/${encodeURIComponent(query)}`)")
    block = block.replace("fetch(`https://otx.alienvault.com/api/v1/indicators/${path}`", "fetch(proxied(`https://otx.alienvault.com/api/v1/indicators/${path}`)")
    block = block.replace("fetch('https://threatfox-api.abuse.ch/api/v1/'", "fetch(proxied('https://threatfox-api.abuse.ch/api/v1/')")
    block = block.replace("fetch('https://urlhaus-api.abuse.ch/v1/url/'", "fetch(proxied('https://urlhaus-api.abuse.ch/v1/url/')")
    block = block.replace("fetch('https://mb-api.abuse.ch/api/v1/'", "fetch(proxied('https://mb-api.abuse.ch/api/v1/')")
    block = block.replace("fetch(`https://api.securitytrails.com/v1/domain/${encodeURIComponent(query)}`", "fetch(proxied(`https://api.securitytrails.com/v1/domain/${encodeURIComponent(query)}`)")
    block = block.replace("fetch(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(query)}`", "fetch(proxied(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(query)}`)")
    block = block.replace("fetch(`https://search.censys.io/api/v2/hosts/${encodeURIComponent(query)}`", "fetch(proxied(`https://search.censys.io/api/v2/hosts/${encodeURIComponent(query)}`)")
    
    new_text = text[:start_idx] + block + text[end_idx:]
    with open("app.js", "w", encoding="utf-8") as f:
        f.write(new_text)
    print("Replaced successfully")
else:
    print("Cound not locate boundaries")
