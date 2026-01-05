"""
Option 1 - URL analysis + robots.txt parsing

A. For each URL, extract:
   - TLD, domain, subdomain, path, file_name, query key-value pairs, port
B. Check if there is a robots.txt (under the same subdomain: scheme://host[:port]/robots.txt) and if there is:
   B.1 Disallowed addresses (base + Disallow paths) for User-agent: *
   B.2 User-agents that are prohibited from use (interpreted as Disallow: /)
   B.3 Crawl-delay if there is one

Notes:
- Uses urllib to fetch robots.txt (no external deps). If the environment blocks outbound
  network, it will gracefully report the failure.
- Uses a small built-in list of multi-part suffixes (sufficient for given URLs).
"""

from __future__ import annotations
import re
from urllib.parse import urlparse, parse_qsl
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


URLS = [
    "https://edition.cnn.com/2025/12/22/media/60-minutes-cecot-bari-weiss-canada-global-tv?iid=cnn_buildContentRecirc_end_recirc&recs_exp=most-popular-article-end&tenant_id=popular.en",
    "https://www.nhm.ac.uk/visit/exhibitions/wildlife-photographer-of-the-year.html",
    "https://is-web.hevra.haifa.ac.il/images/2025_SEM._aa.pdf",
]

MULTIPART_SUFFIXES = ["ac.uk", "co.uk", "gov.uk", "org.uk", "ac.il"]


def split_host(host: str):
    host = host.strip(".")
    lower = host.lower()

    for sfx in MULTIPART_SUFFIXES:
        if lower == sfx:
            return ("", "", sfx)
        if lower.endswith("." + sfx):
            prefix = lower[: -(len(sfx) + 1)]
            parts = prefix.split(".") if prefix else []
            if not parts:
                return ("", "", sfx)
            domain = parts[-1]
            subdomain = ".".join(parts[:-1])
            return (subdomain, domain, sfx)

    parts = lower.split(".") if lower else []
    if len(parts) <= 1:
        return ("", parts[0] if parts else "", "")
    tld = parts[-1]
    domain = parts[-2]
    subdomain = ".".join(parts[:-2])
    return (subdomain, domain, tld)


def parse_url(url: str):
    p = urlparse(url)
    host = p.hostname or ""
    port = p.port
    subdomain, domain, tld = split_host(host)

    path = p.path or ""
    file_name = ""
    if path and not path.endswith("/"):
        file_name = path.split("/")[-1]

    query_pairs = dict(parse_qsl(p.query, keep_blank_values=True))

    return {
        "url": url,
        "scheme": p.scheme,
        "host": host,
        "port": port,
        "tld": tld,
        "domain": domain,
        "subdomain": subdomain,
        "path": path,
        "file_name": file_name,
        "query_pairs": query_pairs,
    }


def fetch_robots(scheme: str, host: str, port: int | None):
    if not host:
        return None, "No host"
    netloc = host if port is None else f"{host}:{port}"
    robots_url = f"{scheme}://{netloc}/robots.txt"
    try:
        req = Request(
            robots_url,
            headers={"User-Agent": "Mozilla/5.0 (IR-class-bot)"}
        )
        with urlopen(req, timeout=10) as resp:
            data = resp.read()
        text = data.decode("utf-8", errors="replace")
        return text, None
    except HTTPError as e:
        return None, f"HTTP {e.code}"
    except URLError as e:
        return None, f"URL error: {e.reason}"
    except Exception as e:
        return None, str(e)


def parse_robots(robots_text: str):
    groups = {}  # ua -> {"disallow": [], "allow": [], "crawl_delay": None}
    current_uas = []

    def ensure(ua_list):
        for ua in ua_list:
            if ua not in groups:
                groups[ua] = {"disallow": [], "allow": [], "crawl_delay": None}

    for raw in robots_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue

        m = re.match(r"(?i)user-agent\s*:\s*(.+)$", line)
        if m:
            ua = m.group(1).strip()
            current_uas = [ua]
            ensure(current_uas)
            continue

        m = re.match(r"(?i)disallow\s*:\s*(.*)$", line)
        if m and current_uas:
            path = m.group(1).strip()
            ensure(current_uas)
            for ua in current_uas:
                groups[ua]["disallow"].append(path)
            continue

        m = re.match(r"(?i)allow\s*:\s*(.*)$", line)
        if m and current_uas:
            path = m.group(1).strip()
            ensure(current_uas)
            for ua in current_uas:
                groups[ua]["allow"].append(path)
            continue

        m = re.match(r"(?i)crawl-delay\s*:\s*(.*)$", line)
        if m and current_uas:
            val = m.group(1).strip()
            ensure(current_uas)
            for ua in current_uas:
                groups[ua]["crawl_delay"] = val
            continue

    return groups


def main():
    print("===== URL ANALYSIS + robots.txt CHECK =====\n")

    for url in URLS:
        info = parse_url(url)

        print(f"URL: {info['url']}")
        print(f"  TLD: {info['tld']}")
        print(f"  Domain: {info['domain']}")
        print(f"  Subdomain: {info['subdomain'] if info['subdomain'] else '(none)'}")
        print(f"  Port: {info['port'] if info['port'] is not None else '(default)'}")
        print(f"  Path: {info['path']}")
        print(f"  File name: {info['file_name'] if info['file_name'] else '(none)'}")
        print(f"  Query pairs: {info['query_pairs'] if info['query_pairs'] else '(none)'}")

        robots_text, err = fetch_robots(info["scheme"], info["host"], info["port"])
        robots_url = f"{info['scheme']}://{info['host']}{'' if info['port'] is None else ':'+str(info['port'])}/robots.txt"
        print(f"  robots.txt: {robots_url}")

        if robots_text is None:
            print(f"    Could not fetch robots.txt: {err}\n")
            continue

        groups = parse_robots(robots_text)

        base = f"{info['scheme']}://{info['host']}{'' if info['port'] is None else ':'+str(info['port'])}"

        # B.1 Disallowed addresses for User-agent: *
        disallow_star = [p for p in groups.get("*", {}).get("disallow", []) if p]
        if disallow_star:
            print("    B.1 Disallowed addresses for User-agent: *")
            for p in disallow_star:
                full = p if p.startswith("http") else base + p
                print(f"      - {full}")
        else:
            print("    B.1 Disallowed addresses for User-agent: * : (none found)")

        # B.2 Prohibited UAs (Disallow: /)
        prohibited = [ua for ua, d in groups.items() if any(x.strip() == "/" for x in d.get("disallow", []))]
        if prohibited:
            print("    B.2 Prohibited User-agents (Disallow: /)")
            for ua in prohibited:
                print(f"      - {ua}")
        else:
            print("    B.2 Prohibited User-agents: (none detected)")

        # B.3 Crawl-delay (prefer '*', else any)
        cd = groups.get("*", {}).get("crawl_delay")
        if cd is None:
            for ua, d in groups.items():
                if d.get("crawl_delay") is not None:
                    cd = d["crawl_delay"]
                    break
        print(f"    B.3 Crawl-delay: {cd if cd is not None else '(not specified)'}\n")


if __name__ == "__main__":
    main()
