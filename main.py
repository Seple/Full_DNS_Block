import datetime
import gzip
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor

exclude_list = {
    "sentry.io",
}

OUTPUT_FILE = "Full_DNS_Block.txt"

ADBLOCK_SOURCES = [
    ## HaGeZi PRO --- NORMAL TEST (Ostatni test zamiana na normal /multi.txt lub PRO /pro.txt)
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
    ## HaGeZi Dynamic DNS
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/dyndns.txt",
    ## HaGeZi Encrypted DNS/DoH/VPN/TOR/Proxy Bypass
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt",
    ## HaGeZi Badware Hoster DNS
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/hoster.txt",
    ## HaGeZi Most Abused TLDs - Aggressive
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/spam-tlds-adblock-aggressive.txt",
    ## HaGeZi Threat Intelligence Feeds - Medium
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt",
]

REGEX_SOURCES = [
    ## HaGeZi DNS Rebind Protection
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adguard/dns-rebind-protection.txt",
]

ALLOW_SOURCES = [
    ## HaGeZi Most Abused TLDs Aggressive - Allowlist
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/spam-tlds-adblock-allow.txt",
]

def fetch_one(url):
    headers = {
        "User-Agent": "Mozilla/5.0",
        "Accept-Encoding": "gzip",
    }
    for _ in range(3):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as response:
                raw_data = response.read()
                if response.headers.get("Content-Encoding") == "gzip":
                    raw_data = gzip.decompress(raw_data)
                return raw_data.decode("utf-8").splitlines()
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return []

def fetch_all_sources(*source_groups):
    all_urls = [url for group in source_groups for url in group]
    if not all_urls:
        return [[] for _ in source_groups]
    with ThreadPoolExecutor(max_workers=len(all_urls)) as executor:
        results = list(executor.map(fetch_one, all_urls))

    grouped = []
    idx = 0
    for group in source_groups:
        n = len(group)
        grouped.append((line for lines in results[idx:idx + n] for line in lines))
        idx += n
    return grouped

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

adblock_lines, regex_lines, allow_lines = fetch_all_sources(
    ADBLOCK_SOURCES, REGEX_SOURCES, ALLOW_SOURCES
)

processed_domains = {domain for line in adblock_lines if (domain := normalize_adblock_domain(line))}
regex_rules = [s for line in regex_lines if (s := line.strip()).startswith('/') and s.endswith('/')]
allow_rules = [s for line in allow_lines if (s := line.strip()).startswith('@@||') and s.endswith('^')]
final_domains = remove_subdomains(processed_domains - exclude_list)
final_output = sorted(f"||{domain}^" for domain in final_domains) + regex_rules + allow_rules

with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    f.write(generate_header(len(final_output)))
    f.writelines(f"{rule}\n" for rule in final_output)
