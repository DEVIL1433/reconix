"""Reconnaissance: DNS, subdomains, ports, tech/CMS fingerprint, TLS, WHOIS, WAF."""
import json
import re
import secrets
import socket
import time
import ssl
import threading
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1723, 3306,
                3389, 5432, 5900, 8000, 8080, 8443, 8888, 9090, 27017]
SUBDOMAIN_WORDS = ["www", "mail", "ftp", "admin", "dev", "staging", "test",
                   "api", "app", "portal", "blog", "shop", "vpn", "remote",
                   "ns1", "ns2", "webmail", "secure", "beta", "old", "backup",
                   "cpanel", "dashboard", "git", "jenkins", "db", "mysql"]
WAF_SIGNATURES = [
    (r"cloudflare", "Cloudflare"), (r"sucuri", "Sucuri"),
    (r"incapsula|imperva", "Imperva Incapsula"), (r"akamai", "Akamai"),
    (r"mod_security|modsecurity", "ModSecurity"), (r"barracuda", "Barracuda"),
    (r"\bf5\b|big-?ip|\basm\b", "F5 BIG-IP"), (r"awsalb|awselb", "AWS ALB/CloudFront"),
    (r"fastly", "Fastly"), (r"stackpath", "StackPath"),
]
TECH_SIGNATURES = [
    (r"wp-content|wp-includes", "WordPress"), (r"joomla|/media/jui/", "Joomla"),
    (r"drupal", "Drupal"), (r"magento|mage/", "Magento"),
    (r"shopify", "Shopify"), (r"ghost/", "Ghost"),
    (r"__next_data__|_next/static", "Next.js"), (r"ng-app|angular", "Angular"),
    (r"data-reactroot|react", "React"), (r"__vue__|vue\.js", "Vue.js"),
    (r"laravel", "Laravel"), (r"django|csrftoken", "Django"),
    (r"asp\.net|__viewstate", "ASP.NET"), (r"express", "Express/Node"),
    (r"jquery[- ]?(\d+\.\d+\.\d+)", "jQuery"),
    (r"bootstrap[- ]?(\d+\.\d+\.\d+)", "Bootstrap"),
]
# (tech-regex, min-safe-version-note, cve, severity) — evidence-based version flags
CVE_MAP = [
    (r"Apache/2\.4\.49\b", "CVE-2021-41773", "Critical",
     "Apache 2.4.49 path traversal -> RCE (CVE-2021-41773)."),
    (r"Apache/2\.4\.50\b", "CVE-2021-42013", "Critical",
     "Apache 2.4.50 incomplete fix — still traversable (CVE-2021-42013)."),
    (r"Apache/2\.2\.", "CVE-2011-3192", "High", "Apache 2.2 is EOL and vulnerable."),
    (r"PHP/5\.", "EOL", "Medium", "PHP 5.x is end-of-life; no security patches."),
    (r"PHP/7\.[0-2]\.", "EOL", "Medium", "PHP <=7.2 is end-of-life."),
    (r"jQuery 1\.", "CVE-2020-11022", "Medium",
     "jQuery 1.x has known XSS issues (CVE-2020-11022/11023)."),
    (r"jQuery 2\.", "CVE-2020-11022", "Medium",
     "jQuery 2.x has known XSS issues (CVE-2020-11022/11023)."),
    (r"jQuery 3\.[0-4]\.", "CVE-2020-11022", "Medium",
     "jQuery <3.5 has known XSS issues (CVE-2020-11022/11023)."),
    (r"Bootstrap 3\.", "CVE-2019-8331", "Low", "Bootstrap 3.x XSS (CVE-2019-8331)."),
    (r"OpenSSL/1\.0\.1[a-f]?\b", "CVE-2014-0160", "Critical",
     "OpenSSL 1.0.1 — Heartbleed (CVE-2014-0160)."),
    (r"Microsoft-IIS/6\.0", "CVE-2017-7269", "Critical",
     "IIS 6.0 WebDAV RCE (CVE-2017-7269)."),
    (r"Microsoft-IIS/[7]\.", "EOL", "Medium", "IIS 7.x is end-of-life."),
    (r"nginx/1\.[0-9]\.", "OLD", "Info", "Very old nginx branch; check patch level."),
]

# Apache HTTP/2 RCE (CVE-2026-119618, CVSS 9.8, CWE-362) — disclosed
# 2026-11-11, fixed in httpd 2.4.71. A race in mod_http2's
# assign_headers() corrupts heap memory when an HTTP/2 request has no
# body, a Content-Type and no Content-Length; it only bites when
# HTTP/2 is actually enabled (h2 / h2c in the Protocols directive).
# The trigger request itself corrupts memory and can crash the worker,
# so this check NEVER sends it — detection is the two conditions a
# safe scanner can observe from outside: a banner version inside the
# affected range AND a negotiated HTTP/2 session (ALPN "h2" on TLS, or
# a 101 to an h2c upgrade on cleartext). Both conditions must hold;
# a version match with HTTP/2 off is not reported.
_APACHE_HTTP2_CVE = "CVE-2026-119618"
_APACHE_HTTP2_RANGE = ((2, 4, 55), (2, 4, 70))
# Second mod_http2 flaw, disclosed 2026-12-09 with httpd 2.4.72:
# CVE-2026-137827 (critical, CWE-820) — missing synchronization when
# concurrent HTTP/2 requests hit a resource that makes httpd do a
# reverse-DNS lookup of the client address (Require host,
# HostnameLookups On/Double, Allow/Deny from <hostname>). Heap
# corruption, child crash, possibly RCE. Affected 2.4.17-2.4.71 —
# note 2.4.71, the fix for CVE-2026-119618 above, is INSIDE this
# range. The rDNS condition lives in server config and cannot be
# observed from outside, so this finding is reported as possible
# exposure with that condition stated plainly, never as confirmed.
_APACHE_HTTP2_CVE2 = "CVE-2026-137827"
_APACHE_HTTP2_RANGE2 = ((2, 4, 17), (2, 4, 71))
_APACHE_RE = re.compile(r"Apache/(\d+)\.(\d+)\.(\d+)")


def parse_apache_version(text):
    """Banner/fingerprint text -> (major, minor, patch) or None."""
    m = _APACHE_RE.search(text or "")
    if not m:
        return None
    try:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _version_in_range(version, low, high):
    return version is not None and low <= version <= high


def negotiated_alpn(host, port, timeout=6):
    """ALPN protocol the server selects on a TLS handshake, or None.

    Offers h2 first, then http/1.1 — exactly what a browser does.
    Never raises; a failed handshake yields None (no finding).
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                return s.selected_alpn_protocol()
    except Exception:
        return None


def h2c_supported(host, port, path="/", timeout=6):
    """True when the server answers 101 to a cleartext h2c upgrade.

    Sends one plain GET for `path` with Upgrade: h2c and reads only
    the status line — no HTTP/2 frames are ever sent, so nothing is
    desynced. The path is the URL the banner came from, so a fixture
    (or vhost) that only offers the upgrade on that path is probed
    correctly.
    """
    target = path or "/"
    req = (f"GET {target} HTTP/1.1\r\nHost: {host}\r\n"
           "Connection: Upgrade, HTTP2-Settings\r\n"
           "Upgrade: h2c\r\n"
           "HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n").encode()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(req)
            s.settimeout(timeout)
            data = b""
            while b"\r\n" not in data and len(data) < 4096:
                chunk = s.recv(1024)
                if not chunk:
                    break
                data += chunk
            return data.startswith(b"HTTP/1.1 101")
    except Exception:
        return False


def apache_http2_rce_check(ctx, base, fingerprint):
    """Apache HTTP/2 RCE exposure (CVE-2026-119618). Never raises.

    Needs BOTH: an Apache banner version in 2.4.55-2.4.70 AND HTTP/2
    negotiated (ALPN h2 on https, h2c 101 on http). The finding is
    banner-based (distro backports possible) — same confidence and
    caveat as the CVE_MAP entries above.
    """
    F = ctx.findings
    fingerprint = fingerprint or {}
    texts = list(fingerprint.get("tech") or [])
    gen = fingerprint.get("generator") or ""
    if gen:
        texts.append(gen)
    for name, ver in (fingerprint.get("versions") or {}).items():
        if name and ver:
            texts.append(f"{name}/{ver}")
    hay = " ".join(texts)
    version = parse_apache_version(hay)
    in_first = _version_in_range(version, *_APACHE_HTTP2_RANGE)
    in_second = _version_in_range(version, *_APACHE_HTTP2_RANGE2)
    if not (in_first or in_second):
        return
    parts = urllib.parse.urlsplit(base or "")
    host = parts.hostname or ""
    if not host:
        return
    scheme = (parts.scheme or "http").lower()
    if scheme == "https":
        proto = negotiated_alpn(host, parts.port or 443)
        http2_on = proto == "h2"
        evidence = (f"Server: Apache/{'.'.join(map(str, version))}; "
                    f"TLS ALPN negotiated '{proto}'")
    else:
        http2_on = h2c_supported(host, parts.port or 80,
                                 parts.path or "/")
        evidence = (f"Server: Apache/{'.'.join(map(str, version))}; "
                    "server answered 101 Switching Protocols to an "
                    "h2c upgrade" if http2_on else
                    f"Server: Apache/{'.'.join(map(str, version))}; "
                    "no h2c upgrade offered")
    if not http2_on:
        return
    distro = any(d in hay for d in
                 ("Debian", "Ubuntu", "Red Hat", "CentOS", "(Win32)"))
    if in_first:
        F.add("Critical",
              f"Apache HTTP/2 RCE Exposure ({_APACHE_HTTP2_CVE})", base,
              "This server runs Apache "
              f"{'.'.join(map(str, version))} with HTTP/2 switched on. "
              "That combination is exposed to a critical remote code "
              "execution flaw in the HTTP/2 module "
              f"({_APACHE_HTTP2_CVE}, CVSS 9.8): a crafted HTTP/2 request "
              "can corrupt the server's memory and run commands. "
              "Upgrade Apache to 2.4.72 or newer, or switch HTTP/2 off "
              "until you can. Evidence: " + evidence + ". "
              "CONFIDENCE: this match is banner/version-based. "
              + ("The banner indicates a distribution build — distro "
                 "vendors BACKPORT security fixes without changing the "
                 "version string, so this may already be patched. "
                 "Verify before reporting."
                 if distro else
                 "Confirm the exact build before reporting."),
              proof=evidence,
              confidence="Possible (banner-based)",
              cwe="CWE-362",
              dedupe_key=("cve", _APACHE_HTTP2_CVE, "http2"))
    if in_second:
        F.add("Critical",
              f"Apache HTTP/2 RCE Exposure ({_APACHE_HTTP2_CVE2})", base,
              "This server runs Apache "
              f"{'.'.join(map(str, version))} with HTTP/2 switched on. "
              "Versions 2.4.17-2.4.71 carry a second critical "
              "mod_http2 flaw "
              f"({_APACHE_HTTP2_CVE2}, disclosed 2026-12-09, fixed in "
              "2.4.72): concurrent HTTP/2 requests to a resource that "
              "makes the server look up the client's hostname in DNS "
              "(a 'Require host' rule, 'HostnameLookups On', or an "
              "Allow/Deny rule naming a host) can corrupt memory, "
              "crash the worker and possibly run commands. That "
              "hostname-lookup condition is in the server config and "
              "CANNOT be confirmed from outside — check the config "
              "before reporting this as exploitable; if no such rule "
              "exists, this flaw does not bite. Upgrade Apache to "
              "2.4.72 or newer regardless. Evidence: " + evidence + ". "
              "CONFIDENCE: banner/version-based, and conditional on "
              "the hostname-lookup config above. "
              + ("The banner indicates a distribution build — distro "
                 "vendors BACKPORT security fixes without changing the "
                 "version string, so this may already be patched. "
                 "Verify before reporting."
                 if distro else
                 "Confirm the exact build before reporting."),
              proof=evidence,
              confidence="Possible (banner-based, config-dependent)",
              cwe="CWE-820",
              dedupe_key=("cve", _APACHE_HTTP2_CVE2, "http2"))


# NGINX HTTP/2 RCE exposure ("nginx2root", CVE-2026-123007 /
# CVE-2026-123633, CVSS 4.0 9.2) — disclosed 2026-11-18, fixed in
# NGINX Open Source 1.30.7 (stable) / 1.31.9 (mainline). CVE-2026-123007
# is an integer underflow in HTTP/2 flow-control accounting (affected
# 1.9.5-1.31.8) and needs only HTTP/2 enabled; CVE-2026-123633 is a
# use-after-free in HTTP/2 connection handling (affected 1.19.7-1.31.8)
# and additionally needs the server to proxy to a backend. The public
# proof-of-concept needs ~128 GB of crafted HTTP/2 traffic against one
# exact build, so a real probe is NOT safely scannable — this check
# NEVER sends it. Detection is the same two observable conditions as
# the Apache check above: a banner version in the affected range AND a
# negotiated HTTP/2 session (ALPN "h2" on TLS, or a 101 to an h2c
# upgrade on cleartext). Both conditions must hold; a version match
# with HTTP/2 off is not reported.
#
# Version-range subtlety: the fixed releases (1.30.7, 1.31.9) sit
# INSIDE the naive 1.9.5-1.31.8 span, so a plain low<=v<=high test
# would wrongly flag patched servers. Vulnerable means 1.9.5-1.30.6
# (stable branch below the fix) or 1.31.0-1.31.8 (mainline below the
# fix); 1.30.7+ stable and 1.31.9+ mainline are fixed.
_NGINX_HTTP2_CVE = "CVE-2026-123007"
_NGINX_HTTP2_CVE2 = "CVE-2026-123633"
_NGINX_RE = re.compile(r"nginx/(\d+)\.(\d+)\.(\d+)")


def parse_nginx_version(text):
    """Banner/fingerprint text -> (major, minor, patch) or None."""
    m = _NGINX_RE.search(text or "")
    if not m:
        return None
    try:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _nginx_http2_vulnerable(version):
    """True when `version` is in the nginx2root HTTP/2 range."""
    if version is None:
        return False
    return ((1, 9, 5) <= version < (1, 30, 7) or
            (1, 31, 0) <= version <= (1, 31, 8))


def _fingerprint_texts(fingerprint):
    """Fingerprint dict -> one searchable string (shared by the
    version checks below)."""
    fingerprint = fingerprint or {}
    texts = list(fingerprint.get("tech") or [])
    gen = fingerprint.get("generator") or ""
    if gen:
        texts.append(gen)
    for name, ver in (fingerprint.get("versions") or {}).items():
        if name and ver:
            texts.append(f"{name}/{ver}")
    return " ".join(texts)


def nginx_http2_rce_check(ctx, base, fingerprint):
    """NGINX HTTP/2 RCE exposure (CVE-2026-123007). Never raises.

    Needs BOTH: an nginx banner version in 1.9.5-1.30.6 / 1.31.0-1.31.8
    AND HTTP/2 negotiated (ALPN h2 on https, h2c 101 on http). The
    finding is banner-based (distro backports possible) — same
    confidence and caveat as the CVE_MAP entries above.
    """
    F = ctx.findings
    hay = _fingerprint_texts(fingerprint)
    version = parse_nginx_version(hay)
    if not _nginx_http2_vulnerable(version):
        return
    parts = urllib.parse.urlsplit(base or "")
    host = parts.hostname or ""
    if not host:
        return
    scheme = (parts.scheme or "http").lower()
    if scheme == "https":
        proto = negotiated_alpn(host, parts.port or 443)
        http2_on = proto == "h2"
        evidence = (f"Server: nginx/{'.'.join(map(str, version))}; "
                    f"TLS ALPN negotiated '{proto}'")
    else:
        http2_on = h2c_supported(host, parts.port or 80,
                                 parts.path or "/")
        evidence = (f"Server: nginx/{'.'.join(map(str, version))}; "
                    "server answered 101 Switching Protocols to an "
                    "h2c upgrade" if http2_on else
                    f"Server: nginx/{'.'.join(map(str, version))}; "
                    "no h2c upgrade offered")
    if not http2_on:
        return
    distro = any(d in hay for d in
                 ("Debian", "Ubuntu", "Red Hat", "CentOS", "(Win32)"))
    also_633 = (version is not None and version >= (1, 19, 7))
    F.add("Critical",
          f"NGINX HTTP/2 RCE Exposure ({_NGINX_HTTP2_CVE})", base,
          "This server runs nginx "
          f"{'.'.join(map(str, version))} with HTTP/2 switched on. "
          "That combination is exposed to a critical remote code "
          "execution flaw in the HTTP/2 module "
          f"({_NGINX_HTTP2_CVE}, CVSS 4.0 9.2): a flaw in HTTP/2 "
          "flow-control accounting can corrupt the server's memory "
          "and run commands. "
          + (f"A second flaw in the same release "
             f"({_NGINX_HTTP2_CVE2}, also CVSS 4.0 9.2) affects this "
             "version too when nginx proxies to a backend. "
             if also_633 else "") +
          "Upgrade nginx to 1.30.7 (stable) or 1.31.9 (mainline) or "
          "newer, or switch HTTP/2 off until you can. Evidence: "
          + evidence + ". "
          "CONFIDENCE: this match is banner/version-based. "
          + ("The banner indicates a distribution build — distro "
             "vendors BACKPORT security fixes without changing the "
             "version string, so this may already be patched. "
             "Verify before reporting."
             if distro else
             "Confirm the exact build before reporting."),
          proof=evidence,
          confidence="Possible (banner-based)",
          cwe="CWE-362",
          dedupe_key=("cve", _NGINX_HTTP2_CVE, "http2"))


# PHP session RCE exposure ("phpAfterShell", CVE-2026-126714, plus
# CVE-2026-115560 in the same release) — disclosed 2026-11-19, fixed
# in PHP 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13 / 8.6.0. CVE-2026-126714
# is a race in the default file-based session handler: a session file
# write that is interrupted mid-way splices old and new session data,
# and the spliced data is then deserialized — object injection leading
# to code execution in the web worker (CVSS 4.0 9.2). CVE-2026-115560
# is a session-serializer mismatch with the same impact and the same
# affected ranges. Proving either flaw needs corrupting live session
# files on the target, so this check NEVER probes it — detection is
# the disclosed PHP version (usually X-Powered-By) inside the affected
# ranges. PHP 8.1 and older are also affected but end-of-life with no
# fix; PHP 7.x/5.x stay covered by the EOL entries in CVE_MAP.
_PHP_SESSION_CVE = "CVE-2026-126714"
_PHP_SESSION_CVE2 = "CVE-2026-115560"
_PHP_RE = re.compile(r"PHP/(\d+)\.(\d+)\.(\d+)([A-Za-z0-9.\-]*)")
_PHP_SESSION_FIXED = {(8, 2): (8, 2, 36), (8, 3): (8, 3, 37),
                      (8, 4): (8, 4, 28), (8, 5): (8, 5, 13)}


def parse_php_version(text):
    """Banner/fingerprint text -> (major, minor, patch, suffix) or None.

    The suffix catches pre-release builds ("RC1", "beta1"): PHP 8.6.0
    release candidates are affected, the 8.6.0 final is fixed.
    """
    m = _PHP_RE.search(text or "")
    if not m:
        return None
    try:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)),
                m.group(4) or "")
    except ValueError:
        return None


def _php_session_affected(version):
    """(major, minor, patch, suffix) -> fixed-version string or None.

    Returns the version to upgrade to when the PHP version is in the
    phpAfterShell affected ranges, else None. PHP 8.1.x is affected
    with no fix (returns "no fix — upgrade branch"); 8.6.0 final and
    newer are fixed; 7.x/5.x are left to the CVE_MAP EOL entries.
    """
    if version is None:
        return None
    major, minor, patch, suffix = version
    if (major, minor) == (8, 1):
        return "no fix — upgrade branch"
    fixed = _PHP_SESSION_FIXED.get((major, minor))
    if fixed is not None:
        return (".".join(map(str, fixed))
                if (major, minor, patch) < fixed else None)
    if (major, minor, patch) == (8, 6, 0):
        return "8.6.0" if suffix else None
    return None


def php_session_rce_check(ctx, base, fingerprint):
    """PHP session RCE exposure (CVE-2026-126714). Never raises.

    Needs only a disclosed PHP version in the affected ranges — the
    flaw lives in the default file-based session handler, so no
    protocol condition applies. Banner-based, same confidence and
    caveat as the CVE_MAP entries above.
    """
    F = ctx.findings
    hay = _fingerprint_texts(fingerprint)
    version = parse_php_version(hay)
    fix = _php_session_affected(version)
    if fix is None:
        return
    ver_str = ".".join(map(str, version[:3])) + version[3]
    distro = any(d in hay for d in
                 ("Debian", "Ubuntu", "Red Hat", "CentOS", "(Win32)"))
    F.add("Critical",
          f"PHP Session RCE Exposure (phpAfterShell, {_PHP_SESSION_CVE})",
          base,
          "This server runs PHP "
          f"{ver_str}. That version is exposed to a critical remote "
          "code execution flaw in PHP's session handling "
          f"({_PHP_SESSION_CVE}, CVSS 4.0 9.2): the default "
          "file-based session handler can splice old and new session "
          "data when a write is interrupted, and the spliced data is "
          "then deserialized — object injection that runs code in the "
          "web worker. A second flaw in the same release "
          f"({_PHP_SESSION_CVE2}, also CVSS 4.0 9.2) shares these "
          "affected versions. "
          + (f"PHP {ver_str} has no fix — move to a supported branch. "
             if fix.startswith("no fix") else
             f"Upgrade PHP to {fix} or newer. ")
          + "Until then, turning session upload progress off "
          "(session.upload_progress.enabled = 0) closes one attack "
          "path only. Evidence: "
          f"disclosed PHP version {ver_str}. "
          "CONFIDENCE: this match is banner/version-based. "
          + ("The banner indicates a distribution build — distro "
             "vendors BACKPORT security fixes without changing the "
             "version string, so this may already be patched. "
             "Verify before reporting."
             if distro else
             "Confirm the exact build before reporting."),
          proof=f"disclosed PHP version {ver_str}",
          confidence="Possible (banner-based)",
          cwe="CWE-502",
          dedupe_key=("cve", _PHP_SESSION_CVE, "session"))


def _is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def dns_lookup(host):
    out = {"host": host, "ips": [], "dns_note": ""}
    try:
        out["ips"] = sorted({ai[4][0] for ai in
                             socket.getaddrinfo(host, None)})
    except Exception as e:
        out["dns_note"] = str(e)
    return out


def subdomain_enum(domain, timeout=4):
    found = set()
    if _is_ip(domain) or "." not in domain or domain in ("localhost",):
        return []
    # CT logs
    try:
        req = urllib.request.Request(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            headers={"User-Agent": "Reconix/4.10"})
        with urllib.request.urlopen(req, timeout=8) as r:
            for entry in json.loads(r.read().decode(errors="replace")):
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.")
                    if name.endswith("." + domain):
                        found.add(name)
    except Exception:
        pass
    # DNS brute force
    def probe(word):
        sub = f"{word}.{domain}"
        try:
            # NOTE: never socket.setdefaulttimeout() here — it mutates
            # process-global state and silently retimes every other
            # socket in the scanner. The system resolver has its own
            # timeouts; the thread pool bounds the blast radius.
            socket.gethostbyname(sub)
            return sub
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(probe, SUBDOMAIN_WORDS):
            if res:
                found.add(res)
    return sorted(found)[:100]


def port_scan(host, ports=COMMON_PORTS, timeout=1.2):
    results = []
    lock = threading.Lock()

    def probe(port):
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            s.settimeout(1.0)
            banner = ""
            try:
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(120).decode(errors="replace").strip()
            except Exception:
                pass
            s.close()
            with lock:
                results.append({"port": port, "banner": banner[:100]})
        except Exception:
            pass
    with ThreadPoolExecutor(max_workers=16) as ex:
        list(ex.map(probe, ports))
    return sorted(results, key=lambda p: p["port"])


def tls_analysis(host, port=443):
    out = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                out["protocol"] = s.version()
                out["cipher"] = s.cipher()[0] if s.cipher() else ""
                cert = s.getpeercert(binary_form=False) or {}
                out["subject"] = str(cert.get("subject", ""))
                out["issuer"] = str(cert.get("issuer", ""))
                out["not_after"] = cert.get("notAfter", "")
                out["not_before"] = cert.get("notBefore", "")
                try:
                    sans = [v for k, v in cert.get("subjectAltName", [])
                            if k == "DNS"]
                    out["sans"] = sans[:10]
                except Exception:
                    out["sans"] = []
                if out["not_after"]:
                    try:
                        exp = datetime.strptime(out["not_after"],
                                                "%b %d %H:%M:%S %Y %Z")
                        exp = exp.replace(tzinfo=timezone.utc)
                        out["days_left"] = (exp - datetime.now(timezone.utc)).days
                    except Exception:
                        pass
    except Exception as e:
        out["error"] = str(e)
    return out


def whois_lookup(domain, timeout=6):
    if _is_ip(domain) or "." not in domain:
        return {}
    try:
        def query(server, q):
            s = socket.create_connection((server, 43), timeout=timeout)
            s.sendall((q + "\r\n").encode())
            data = b""
            deadline = time.time() + 20
            while len(data) < 65536 and time.time() < deadline:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            return data.decode(errors="replace")
        resp = query("whois.iana.org", domain)
        m = re.search(r"refer:\s*(\S+)", resp)
        if m:
            resp = query(m.group(1), domain)
        out = {}
        for key, pat in (("registrar", r"registrar:\s*(.+)"),
                         ("expires", r"(?:expiry date|expiration date|registry expiry date):\s*(.+)"),
                         ("created", r"(?:creation date|created):\s*(.+)"),
                         ("registrant_org", r"registrant organization:\s*(.+)")):
            mm = re.search(pat, resp, re.I)
            if mm:
                out[key] = mm.group(1).strip()[:120]
        return out
    except Exception:
        return {}


def fingerprint(base_resp, pages):
    tech = set()
    hay = ""
    if base_resp is not None:
        hay += " ".join(f"{k}: {v}" for k, v in base_resp.raw_headers)
        hay += " " + (base_resp.body or "")[:60000]
    for _u, r in pages[:8]:
        hay += " " + (r.body or "")[:20000]
        hay += " " + " ".join(src for src in
                              re.findall(r'src="([^"]+)"', r.body or ""))
    versions = {}
    for pat, name in TECH_SIGNATURES:
        m = re.search(pat, hay, re.I)
        if m:
            tech.add(name)
            if m.groups() and m.group(1):
                versions[name] = m.group(1)
    if base_resp is not None:
        server = base_resp.header("server")
        powered = base_resp.header("x-powered-by")
        if server:
            tech.add(server)
        if powered:
            tech.add(powered)
    waf = []
    header_hay = hay[:8000]
    for pat, name in WAF_SIGNATURES:
        if re.search(pat, header_hay, re.I):
            waf.append(name)
    gen = re.search(r'<meta[^>]+name="generator"[^>]+content="([^"]+)"', hay, re.I)
    cms_version = gen.group(1) if gen else ""
    return {"tech": sorted(tech), "versions": versions, "waf": waf,
            "generator": cms_version}


# Exposed Vite dev server (CVE-2026-140097, CVSS 4.0 9.1, CISA KEV
# 2026-12-11) — a code-injection flaw in the Vite development server
# lets an unauthenticated remote attacker read local files and run
# code in the dev process, but only when the dev server is exposed
# to the network (--host / server.host, or behind a reverse proxy).
# Fixed 2026-11-09 in vite 6.4.6 / 7.3.8 / 8.1.7 / 8.2.5 / 8.3.7
# (vite-plus 1.5.1); affected 4.0.0-6.4.5, 7.0.0-7.3.7, 8.0.0-8.1.6,
# 8.2.0-8.2.4, 8.3.0-8.3.6. This check NEVER sends the exploit: it
# only fetches /@vite/client, the HMR client script a dev server
# serves and a production build never does, and requires Vite's own
# markers in the body plus a control request that must NOT return
# the same markers (an SPA catch-all answering every path with the
# same page never flags). The dev-server exposure itself is the
# proven fact; the version is usually not disclosed, so the CVE is
# stated as conditional on the version unless a version string is
# actually seen in the client body.
_VITE_CVE = "CVE-2026-140097"
_VITE_MARKERS = ("createHotContext", "import.meta.hot", "__vite__",
                 "vite/client")


def vite_version_affected(version):
    """True when a vite version tuple is in the CVE-2026-140097 range."""
    if version is None:
        return False
    return ((4, 0, 0) <= version <= (6, 4, 5) or
            (7, 0, 0) <= version <= (7, 3, 7) or
            (8, 0, 0) <= version <= (8, 1, 6) or
            (8, 2, 0) <= version <= (8, 2, 4) or
            (8, 3, 0) <= version <= (8, 3, 6))


def _vite_markers_in(body):
    return [m for m in _VITE_MARKERS if m in (body or "")]


def vite_dev_server_check(ctx, base):
    """Exposed Vite dev server. Never raises, never sends the exploit."""
    client = ctx.client
    root = (base or "").rstrip("/") + "/"
    resp = client.fetch(root + "@vite/client")
    if resp is None or resp.status != 200:
        return
    markers = _vite_markers_in(resp.body)
    if len(markers) < 2:
        return
    # Control: a random sibling path must not return the same client
    # markers — otherwise this is a catch-all, not a dev server.
    control = client.fetch(
        root + "@vite/reconix-control-" + secrets.token_hex(6))
    if control is not None and control.status == 200 and \
            len(_vite_markers_in(control.body)) >= 2:
        return
    m = re.search(r"vite[/@ ]v?(\d+)\.(\d+)\.(\d+)", resp.body or "",
                  re.I)
    version = tuple(int(g) for g in m.groups()) if m else None
    affected = vite_version_affected(version)
    ver_txt = ".".join(map(str, version)) if version else None
    if affected:
        severity = "Critical"
        title = f"Exposed Vite Dev Server RCE ({_VITE_CVE})"
        detail = (f"The Vite dev server here reports version {ver_txt}, "
                  f"inside the {_VITE_CVE} affected range (CVSS 9.1, "
                  "actively exploited, CISA KEV): an unauthenticated "
                  "attacker can read local files and run code in the "
                  "dev process. ")
    elif version:
        severity = "High"
        title = "Exposed Vite Dev Server"
        detail = (f"The Vite dev server here reports version {ver_txt}, "
                  f"outside the {_VITE_CVE} affected ranges, but a dev "
                  "server should still never face the network: it "
                  "serves unbuilt source and local file paths. ")
    else:
        severity = "High"
        title = "Exposed Vite Dev Server"
        detail = ("A Vite development server is reachable here. Its "
                  "version is not disclosed, so check it now: versions "
                  "4.0.0-6.4.5, 7.0.0-7.3.7, 8.0.0-8.1.6, 8.2.0-8.2.4 "
                  f"and 8.3.0-8.3.6 carry {_VITE_CVE} (CVSS 9.1, "
                  "actively exploited, CISA KEV) — unauthenticated "
                  "local-file read and code execution in the dev "
                  "process. ")
    evidence = (f"GET /@vite/client -> 200 with Vite HMR markers "
                f"({', '.join(markers)}); control path did not return "
                "them")
    ctx.findings.add(
        severity, title, root + "@vite/client",
        detail + "Take the dev server off the network (bind it to "
        "localhost, remove --host / server.host, or block it at the "
        "proxy), upgrade Vite to 6.4.6 / 7.3.8 / 8.1.7 / 8.2.5 / "
        "8.3.7 or newer for your line, restart it, and treat any "
        "secrets on that machine as exposed if it ran an affected "
        "version while reachable. Evidence: " + evidence + ".",
        proof=evidence,
        confidence="Confirmed (dev server reachable)" if not affected
        else "Confirmed (dev server + affected version)",
        cwe="CWE-489",
        dedupe_key=("vite", "dev-server"))


def run_recon(ctx, base):
    """Returns a recon dict; also emits findings for ports/TLS/CVE/tech."""
    F, client = ctx.findings, ctx.client
    parts = urllib.parse.urlsplit(base)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    recon = {"host": host}
    emit = ctx.emit if hasattr(ctx, "emit") else (lambda m: None)
    emit(f"Recon: DNS/TLS/tech for {host}")
    recon["dns"] = dns_lookup(host)
    recon["subdomains"] = subdomain_enum(host)
    if recon["subdomains"]:
        F.add("Info", "Subdomains Discovered", base,
              f"{len(recon['subdomains'])} subdomain(s) found via CT logs / DNS: "
              + ", ".join(recon["subdomains"][:15]),
              dedupe_key=("recon", "subs"))
    base_resp = client.fetch(base)
    pages = [(base, base_resp)] if base_resp.status else []
    recon["fingerprint"] = fingerprint(base_resp, pages)
    for w in recon["fingerprint"]["waf"]:
        F.add("Info", f"WAF/CDN Detected: {w}", base,
              "A WAF/CDN signature was seen in response headers; expect some "
              "payloads to be filtered.", dedupe_key=("waf", w))
    tech_str = " ".join(recon["fingerprint"]["tech"]) + " " + \
        recon["fingerprint"]["generator"]
    for pat, cve, sev, note in CVE_MAP:
        if re.search(pat, tech_str):
            distro = any(d in tech_str for d in
                         ("Debian", "Ubuntu", "Red Hat", "CentOS", "(Win32)"))
            F.add(sev, f"Known Vulnerable Component ({cve})", base,
                  note + f" Evidence: {re.search(pat, tech_str).group(0)}."
                  " CONFIDENCE: this match is banner/version-based. "
                  + ("The banner indicates a distribution build — distro "
                     "vendors BACKPORT security fixes without changing the "
                     "version string, so this may already be patched. "
                     "Verify before reporting."
                     if distro else
                     "Confirm the exact build before reporting."),
                  proof=f"matched {pat} in fingerprint: {tech_str[:160]}",
                  confidence="Possible (banner-based)",
                  cwe="CWE-1104", dedupe_key=("cve", cve, pat))
    # Apache HTTP/2 RCE (CVE-2026-119618): version in the affected
    # range AND HTTP/2 actually negotiated — one safe probe each, and
    # a failed probe is a pass, never a finding.
    try:
        apache_http2_rce_check(ctx, base, recon["fingerprint"])
    except Exception as e:
        emit(f"Apache HTTP/2 check partial failure: {e}")
    # NGINX HTTP/2 RCE (nginx2root, CVE-2026-123007): same shape —
    # banner version in the affected range AND HTTP/2 negotiated.
    try:
        nginx_http2_rce_check(ctx, base, recon["fingerprint"])
    except Exception as e:
        emit(f"NGINX HTTP/2 check partial failure: {e}")
    # PHP session RCE (phpAfterShell, CVE-2026-126714): disclosed PHP
    # version in the affected ranges. Version-only; no probe is sent.
    try:
        php_session_rce_check(ctx, base, recon["fingerprint"])
    except Exception as e:
        emit(f"PHP session check partial failure: {e}")
    # Exposed Vite dev server (CVE-2026-140097): one safe GET of
    # /@vite/client plus a control path; never the exploit.
    try:
        vite_dev_server_check(ctx, base)
    except Exception as e:
        emit(f"Vite dev server check partial failure: {e}")
    emit("Recon: port scan (top ports)")
    scan_ports = list(dict.fromkeys(COMMON_PORTS + [port]))
    recon["ports"] = port_scan(host, ports=scan_ports)
    for p in recon["ports"]:
        if p["port"] not in (80, 443, port):
            F.add("Info", f"Open Port Discovered: {p['port']}", base,
                  f"Service listening on {host}:{p['port']}"
                  + (f" — banner: {p['banner']}" if p["banner"] else ""),
                  dedupe_key=("port", p["port"]))
    if parts.scheme == "https" or port == 443:
        recon["tls"] = tls_analysis(host, 443 if port in (443, 80) else port)
        tls = recon["tls"]
        if tls.get("days_left") is not None:
            if tls["days_left"] < 0:
                F.add("High", "TLS Certificate Expired", base,
                      f"Certificate expired {-tls['days_left']} day(s) ago.",
                      proof=f"notAfter={tls.get('not_after')}", cwe="CWE-295")
            elif tls["days_left"] < 30:
                F.add("Low", "TLS Certificate Expiring Soon", base,
                      f"Certificate expires in {tls['days_left']} day(s).",
                      proof=f"notAfter={tls.get('not_after')}", cwe="CWE-295")
        if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            F.add("Medium", "Weak TLS Protocol", base,
                  f"Server negotiated {tls['protocol']}.",
                  proof=f"protocol={tls.get('protocol')}", cwe="CWE-327")
    else:
        recon["tls"] = {}
    recon["whois"] = whois_lookup(host)
    return recon
