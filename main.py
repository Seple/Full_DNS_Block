import datetime
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor

exclude_list = {
    "sentry.io",
}

OUTPUT_FILE = "Full_DNS_Block.txt"

ADBLOCK_SOURCES = [
    ## HaGeZi PRO mini
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/pro.mini.txt",
    ## HaGeZi Dynamic DNS
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/dyndns.txt",
    ## HaGeZi Encrypted DNS/DoH/VPN/TOR/Proxy Bypass
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/doh-vpn-proxy-bypass.txt",
    ## HaGeZi Badware Hoster DNS
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/hoster.txt",
    ## HaGeZi Most Abused TLDs - Aggressive
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/spam-tlds-adblock-aggressive.txt",
    ## HaGeZi Threat Intelligence Feeds - Medium
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/tif.medium.txt",
]

REGEX_SOURCES = [
    ## HaGeZi DNS Rebind Protection
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adguard/dns-rebind-protection.txt",
]

ALLOW_SOURCES = [
    ## HaGeZi Most Abused TLDs Aggressive - Allowlist
	"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/spam-tlds-adblock-allow.txt",
]

def fetch_lists(urls):
    def fetch_one(url):
        retries = 3
        for attempt in range(retries):
            try:
                with urllib.request.urlopen(url, timeout=5) as response:
                    return response.read().decode("utf-8").splitlines()
            except (urllib.error.URLError, TimeoutError):
                continue
        return []

    with ThreadPoolExecutor(max_workers=len(urls)) as executor:
        return [line for lines in executor.map(fetch_one, urls) for line in lines]

def remove_subdomains(domains):
    sorted_domains = sorted(domains, key=len)
    filtered_domains = set()
    for domain in sorted_domains:
        idx = domain.find('.')
        while idx != -1:
            if domain[idx + 1:] in filtered_domains:
                break
            idx = domain.find('.', idx + 1)
        else:
            filtered_domains.add(domain)
    return filtered_domains

def generate_header(rule_count):
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    return f"""[Adblock Plus]
! Title: Full_DNS_Block
! Description: Linked lists to reduce size
! Homepage: https://github.com/Seple/Full_DNS_Block
! Last modified: {timestamp} UTC
! Number of entries: {rule_count}
"""

VALID_MODIFIERS = {'document', 'doc', 'all', 'popup', 'network'}
VALID_ASCII_LDH = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
def normalize_adblock_domain(line):
    line = line.strip()
    if not line.startswith("||"):
        return None
    if line.endswith("^"):
        domain = line[2:-1].lower()
    else:
        caret_idx = line.find('^', 2)
        if caret_idx == -1 or line[caret_idx + 1] != '$':
            return None
        mods = {m.strip() for m in line[caret_idx + 2:].split(",") if m.strip()}
        if not mods.issubset(VALID_MODIFIERS):
            return None
        domain = line[2:caret_idx].strip().lower()

    if not domain or len(domain) > 253 or domain[0] == '.' or domain[-1] == '.' or not VALID_ASCII_LDH.issuperset(domain):
        return None
    domain_parts = domain.split('.')
    if any(not part or len(part) > 63 or part[0] == '-' or part[-1] == '-' for part in domain_parts):
        return None
    if len(domain_parts) >= 2 and all(p.isdigit() for p in domain_parts):
        return None
    return domain

processed_domains = {domain for line in fetch_lists(ADBLOCK_SOURCES) if (domain := normalize_adblock_domain(line))}
regex_rules = [s for line in fetch_lists(REGEX_SOURCES) if (s := line.strip()).startswith('/') and s.endswith('/')]
allow_rules = [s for line in fetch_lists(ALLOW_SOURCES) if (s := line.strip()).startswith('@@||') and s.endswith('^')]
final_domains = remove_subdomains(processed_domains - exclude_list)
final_output = sorted(f"||{domain}^" for domain in final_domains) + regex_rules + allow_rules

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write(generate_header(len(final_output)))
    f.write("\n".join(final_output) + "\n")
