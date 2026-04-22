import os
import time
from typing import Dict, Optional
import requests
import base64

# Optional deps for WHOIS
try:
    from ipwhois import IPWhois  # type: ignore
except Exception:
    IPWhois = None  # type: ignore

try:
    import whois as dwhois  # python-whois package
except Exception:
    dwhois = None


def get_api_keys() -> Dict[str, Optional[str]]:
    return {
        "virustotal": os.getenv("VT_API_KEY"),
        "ipinfo": os.getenv("IPINFO_TOKEN"),
        "geoip2_account_id": os.getenv("GEOIP2_ACCOUNT_ID"),
        "geoip2_license_key": os.getenv("GEOIP2_LICENSE_KEY"),
    }


def configured_providers() -> Dict[str, bool]:
    keys = get_api_keys()
    return {
        "virustotal": bool(keys.get("virustotal")),
        "ipinfo": bool(keys.get("ipinfo")),
        "geoip2": bool(keys.get("geoip2_account_id") and keys.get("geoip2_license_key")),
    }


def has_any_intel() -> bool:
    cfg = configured_providers()
    return any(cfg.values())


def lookup_ip_stub(ip: str) -> Dict:
    cfg = configured_providers()
    return {
        "input": ip,
        "configured": cfg,
        "note": "Live lookup not implemented yet. Configure API keys to enable in later steps.",
    }


def lookup_url_stub(url: str) -> Dict:
    cfg = configured_providers()
    return {
        "input": url,
        "configured": cfg,
        "note": "Live lookup not implemented yet. Configure API keys to enable in later steps.",
    }


# ------------------------------
# GeoIP via ipinfo.io (simple TTL cache)
# ------------------------------
_CACHE: Dict[str, Dict] = {}
_TTL_SECONDS = 300


def _cache_get(key: str) -> Optional[Dict]:
    rec = _CACHE.get(key)
    if not rec:
        return None
    if (time.time() - rec.get("_ts", 0)) > _TTL_SECONDS:
        _CACHE.pop(key, None)
        return None
    return rec.get("data")


def _cache_set(key: str, data: Dict):
    _CACHE[key] = {"_ts": time.time(), "data": data}


def lookup_ip_geo(ip: str) -> Dict:
    """GeoIP lookup using ipinfo.io. Requires IPINFO_TOKEN env var.
    Returns a compact dict with key attributes and raw payload.
    """
    keys = get_api_keys()
    token = keys.get("ipinfo")
    if not token:
        return {"input": ip, "source": "ipinfo", "configured": False, "error": "IPINFO_TOKEN not set"}
    cache_key = f"ipinfo:{ip}"
    cached = _cache_get(cache_key)
    if cached:
        return cached
    url = f"https://ipinfo.io/{ip}?token={token}"
    try:
        resp = requests.get(url, timeout=6)
        if resp.status_code != 200:
            data = {"input": ip, "source": "ipinfo", "configured": True, "http_status": resp.status_code}
            _cache_set(cache_key, data)
            return data
        j = resp.json()
        org = j.get("org") or ""
        asn = None
        if org and org.split():
            first = org.split()[0]
            if first.upper().startswith("AS"):
                asn = first.upper()
        data = {
            "input": ip,
            "source": "ipinfo",
            "configured": True,
            "ip": j.get("ip"),
            "city": j.get("city"),
            "region": j.get("region"),
            "country": j.get("country"),
            "loc": j.get("loc"),
            "org": org,
            "asn": asn,
            "hostname": j.get("hostname"),
            "anycast": j.get("anycast"),
            "raw": j,
        }
        _cache_set(cache_key, data)
        return data
    except requests.RequestException as e:
        data = {"input": ip, "source": "ipinfo", "configured": True, "error": str(e)}
        _cache_set(cache_key, data)
        return data

# ------------------------------
# WHOIS: IP and Domain (cached)
# ------------------------------
def lookup_ip_whois(ip: str) -> Dict:
    """Lookup IP WHOIS/ASN info using ipwhois (if installed)."""
    if IPWhois is None:
        return {"input": ip, "source": "ipwhois", "error": "ipwhois package not available"}
    cache_key = f"ipwhois:{ip}"
    cached = _cache_get(cache_key)
    if cached:
        return cached
    try:
        obj = IPWhois(ip)
        res = obj.lookup_rdap(asn_methods=["whois", "http"], depth=1)
        data = {
            "input": ip,
            "source": "ipwhois",
            "asn": res.get("asn"),
            "asn_cidr": res.get("asn_cidr"),
            "asn_country_code": res.get("asn_country_code"),
            "asn_description": res.get("asn_description"),
            "network_name": (res.get("network") or {}).get("name"),
            "network_cidr": (res.get("network") or {}).get("cidr"),
            "nir": res.get("nir"),
            "raw": res,
        }
        _cache_set(cache_key, data)
        return data
    except Exception as e:
        data = {"input": ip, "source": "ipwhois", "error": str(e)}
        _cache_set(cache_key, data)
        return data


def _extract_domain(host_or_url: str) -> str:
    from urllib.parse import urlparse
    s = (host_or_url or "").strip()
    if not s:
        return ""
    try:
        pr = urlparse(s)
        host = pr.netloc or pr.path or s
    except Exception:
        host = s
    host = host.strip()
    if host.lower().startswith("www."):
        host = host[4:]
    return host


def lookup_domain_whois(domain_or_url: str) -> Dict:
    """Lookup Domain WHOIS using python-whois (if installed)."""
    if dwhois is None:
        return {"input": domain_or_url, "source": "domain-whois", "error": "python-whois package not available"}
    domain = _extract_domain(domain_or_url)
    if not domain:
        return {"input": domain_or_url, "source": "domain-whois", "error": "empty domain"}
    cache_key = f"dwhois:{domain}"
    cached = _cache_get(cache_key)
    if cached:
        return cached
    try:
        res = dwhois.whois(domain)
        data = {
            "input": domain_or_url,
            "domain": domain,
            "source": "domain-whois",
            "registrar": res.get("registrar"),
            "creation_date": str(res.get("creation_date")),
            "expiration_date": str(res.get("expiration_date")),
            "updated_date": str(res.get("updated_date")),
            "status": res.get("status"),
            "name_servers": res.get("name_servers"),
            "raw": dict(res),
        }
        _cache_set(cache_key, data)
        return data
    except Exception as e:
        data = {"input": domain_or_url, "domain": domain, "source": "domain-whois", "error": str(e)}
        _cache_set(cache_key, data)
        return data

# ------------------------------
# VirusTotal: IP and URL reputation (cached)
# ------------------------------
def _get_vt_key() -> Optional[str]:
    return get_api_keys().get("virustotal")


def lookup_vt_ip(ip: str) -> Dict:
    key = _get_vt_key()
    if not key:
        return {"input": ip, "source": "virustotal", "configured": False, "error": "VT_API_KEY not set"}
    cache_key = f"vtip:{ip}"
    cached = _cache_get(cache_key)
    if cached:
        return cached
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        resp = requests.get(url, headers={"x-apikey": key}, timeout=8)
        if resp.status_code != 200:
            data = {"input": ip, "source": "virustotal", "configured": True, "http_status": resp.status_code}
            _cache_set(cache_key, data)
            return data
        j = resp.json()
        stats = (((j or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats", {})
        rep = {
            "input": ip,
            "source": "virustotal",
            "configured": True,
            "harmless": stats.get("harmless"),
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "undetected": stats.get("undetected"),
            "timeout": stats.get("timeout"),
            "raw": j,
        }
        _cache_set(cache_key, rep)
        return rep
    except requests.RequestException as e:
        data = {"input": ip, "source": "virustotal", "configured": True, "error": str(e)}
        _cache_set(cache_key, data)
        return data


def _vt_url_id(url: str) -> str:
    # VT v3 URL id: base64 urlsafe, no padding
    b = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return b.strip("=")


def lookup_vt_url(url: str) -> Dict:
    key = _get_vt_key()
    if not key:
        return {"input": url, "source": "virustotal", "configured": False, "error": "VT_API_KEY not set"}
    # Use URL id; VT requires submission for fresh scan, but we query reputation first.
    uid = _vt_url_id(url)
    cache_key = f"vturl:{uid}"
    cached = _cache_get(cache_key)
    if cached:
        return cached
    endpoint = f"https://www.virustotal.com/api/v3/urls/{uid}"
    try:
        resp = requests.get(endpoint, headers={"x-apikey": key}, timeout=10)
        if resp.status_code == 404:
            # Not known; return minimal info
            data = {"input": url, "source": "virustotal", "configured": True, "known": False, "http_status": 404}
            _cache_set(cache_key, data)
            return data
        if resp.status_code != 200:
            data = {"input": url, "source": "virustotal", "configured": True, "http_status": resp.status_code}
            _cache_set(cache_key, data)
            return data
        j = resp.json()
        stats = (((j or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats", {})
        rep = {
            "input": url,
            "source": "virustotal",
            "configured": True,
            "known": True,
            "harmless": stats.get("harmless"),
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "undetected": stats.get("undetected"),
            "timeout": stats.get("timeout"),
            "raw": j,
        }
        _cache_set(cache_key, rep)
        return rep
    except requests.RequestException as e:
        data = {"input": url, "source": "virustotal", "configured": True, "error": str(e)}
        _cache_set(cache_key, data)
        return data


# ------------------------------
# Risk scoring utilities
# ------------------------------
def _clamp(x: float, lo: float = 0.0, hi: float = 10.0) -> float:
    return max(lo, min(hi, x))


def score_ip(ip: str, use_live: bool = True) -> Dict:
    """Compute a 0-10 risk score for an IP.
    Heuristics + optional live sources (ipinfo, ipwhois, VirusTotal).
    Returns dict with score, reasons, and optionally provider snippets.
    """
    reasons = []
    score = 0.0

    # Basic heuristic: private/reserved ranges are low risk; invalid format increases risk
    try:
        import ipaddress as _ip
        obj = _ip.ip_address(ip)
        if obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_link_local or obj.is_multicast:
            reasons.append("private_or_reserved")
            score += 0.5
    except Exception:
        reasons.append("invalid_ip_format")
        score += 3.0

    details = {}

    if use_live:
        cfg = configured_providers()
        # GeoIP (ipinfo)
        if cfg.get("ipinfo"):
            gi = lookup_ip_geo(ip)
            details["geo"] = gi
            if gi.get("country") in {"RU", "KP"}:  # example weighting (placeholder)
                reasons.append(f"country={gi.get('country')}")
                score += 0.5
            asn_desc = (gi.get("org") or "") + " " + (gi.get("asn") or "")
            if "TOR" in asn_desc.upper():
                reasons.append("tor_like_asn")
                score += 2.0
        # IP WHOIS
        if IPWhois is not None:
            wi = lookup_ip_whois(ip)
            details["whois"] = wi
            if str(wi.get("asn_description", "")).lower().find("hosting") >= 0:
                reasons.append("hosting_asn")
                score += 0.5
        # VirusTotal IP reputation
        vt = lookup_vt_ip(ip)
        if vt.get("configured") or (vt.get("raw") is not None or vt.get("http_status") is not None or vt.get("error") is not None):
            details["vt_ip"] = vt
            mal = (vt.get("malicious") or 0) + (vt.get("suspicious") or 0)
            if mal >= 10:
                reasons.append("vt_many_detections")
                score += 6.0
            elif mal >= 3:
                reasons.append("vt_some_detections")
                score += 3.0
            elif mal >= 1:
                reasons.append("vt_few_detections")
                score += 1.5

    score = _clamp(score)
    return {"input": ip, "type": "ip", "risk_score": round(score, 2), "reasons": reasons, "details": details}


def _heuristic_url(u: str) -> Dict:
    s = u or ""
    sl = s.lower()
    many_digits = sum(c.isdigit() for c in s) >= 8
    susp_seq = any(x in sl for x in ["../", "%00", "%2e%2e", "<script", " union ", " select ", " drop ", " or 1=1", "--", ";--", "%3cscript"])
    qlen = len(s.split("?", 1)[1]) if "?" in s else 0
    depth = len([p for p in s.split("?", 1)[0].split("/") if p])
    heuristic = (2.0 if susp_seq else 0.0) + (1.0 if qlen > 150 else 0.0) + (0.5 if depth > 6 else 0.0) + (0.5 if many_digits else 0.0)
    return {"heuristic": heuristic, "many_digits": many_digits, "susp_seq": susp_seq, "path_depth": depth, "query_len": qlen}


def score_url(url: str, use_live: bool = True) -> Dict:
    """Compute a 0-10 risk score for a URL/path with optional VT reputation.
    """
    reasons = []
    score = 0.0
    details = {}

    h = _heuristic_url(url)
    details["heuristic"] = h
    score += h["heuristic"]
    if h["susp_seq"]:
        reasons.append("suspicious_sequence")
    if h["query_len"] > 150:
        reasons.append("long_query")
    if h["path_depth"] > 6:
        reasons.append("deep_path")
    if h["many_digits"]:
        reasons.append("many_digits")

    if use_live:
        vt = lookup_vt_url(url)
        details["vt_url"] = vt
        if vt.get("configured"):
            mal = (vt.get("malicious") or 0) + (vt.get("suspicious") or 0)
            if mal >= 10:
                reasons.append("vt_many_detections")
                score += 6.0
            elif mal >= 3:
                reasons.append("vt_some_detections")
                score += 3.0
            elif mal >= 1:
                reasons.append("vt_few_detections")
                score += 1.5

    score = _clamp(score)
    return {"input": url, "type": "url", "risk_score": round(score, 2), "reasons": reasons, "details": details}
