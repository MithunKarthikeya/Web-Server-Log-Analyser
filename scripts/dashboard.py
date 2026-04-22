import os
import glob
import re
from urllib.parse import urlparse, unquote
from ipaddress import ip_address
import pandas as pd
import streamlit as st
import sys
import time

# Ensure we can import sibling modules when running via `streamlit run scripts/dashboard.py`
sys.path.append(os.path.dirname(__file__))
try:
    from live_intel import (
        has_any_intel,
        configured_providers,
        lookup_ip_stub,
        lookup_url_stub,
        lookup_ip_geo,
        lookup_ip_whois,
        lookup_domain_whois,
        lookup_vt_ip,
        lookup_vt_url,
        score_ip,
        score_url,
    )
except Exception:
    # Fallback no-op implementations if import fails
    has_any_intel = lambda: False
    configured_providers = lambda: {}
    def lookup_ip_stub(ip: str):
        return {"input": ip, "note": "live_intel import failed"}
    def lookup_url_stub(url: str):
        return {"input": url, "note": "live_intel import failed"}
    def lookup_ip_geo(ip: str):
        return {"input": ip, "note": "live_intel import failed"}
    def lookup_ip_whois(ip: str):
        return {"input": ip, "note": "live_intel import failed"}
    def lookup_domain_whois(domain: str):
        return {"input": domain, "note": "live_intel import failed"}
    def lookup_vt_ip(ip: str):
        return {"input": ip, "note": "live_intel import failed"}
    def lookup_vt_url(url: str):
        return {"input": url, "note": "live_intel import failed"}
    def score_ip(ip: str, use_live: bool = False):
        return {"input": ip, "note": "live_intel import failed"}
    def score_url(url: str, use_live: bool = False):
        return {"input": url, "note": "live_intel import failed"}

OUTPUT_DIR = "output"
FAKE_IPS_DIR = os.path.join(OUTPUT_DIR, "fake_ips")
FAKE_URLS_DIR = os.path.join(OUTPUT_DIR, "fake_urls")

PNG_TOP_URLS = os.path.join(OUTPUT_DIR, "top_urls.png")
PNG_TOP_IPS = os.path.join(OUTPUT_DIR, "top_ips.png")
PNG_STATUS = os.path.join(OUTPUT_DIR, "status_distribution.png")
PNG_ERRORS = os.path.join(OUTPUT_DIR, "error_urls.png")
PNG_PEAK = os.path.join(OUTPUT_DIR, "peak_hours.png")

st.set_page_config(page_title="Web Log Anomaly Dashboard", layout="wide")

@st.cache_data(show_spinner=False)
def load_spark_csv_dir(dir_path: str) -> pd.DataFrame:
    if not os.path.isdir(dir_path):
        return pd.DataFrame()
    # find first CSV inside the directory (Spark output)
    csv_files = glob.glob(os.path.join(dir_path, "*.csv"))
    if not csv_files:
        # sometimes Spark may nest further
        csv_files = glob.glob(os.path.join(dir_path, "**", "*.csv"), recursive=True)
    if not csv_files:
        return pd.DataFrame()
    df = pd.read_csv(csv_files[0])
    return df

# Header
st.title("Web Log Anomaly Dashboard")
st.caption("Review flagged suspicious IPs and URLs from Spark analysis")

# Load data
fake_ips = load_spark_csv_dir(FAKE_IPS_DIR)
fake_urls = load_spark_csv_dir(FAKE_URLS_DIR)

# Tabs
tabs = st.tabs(["Overview", "Suspicious IPs", "Suspicious URLs", "Live Intel", "Live Monitor", "Validate"]) 

# Overview Tab
with tabs[0]:
    col1, col2, col3 = st.columns(3)
    with col1:
        if not fake_ips.empty:
            fi = fake_ips.copy()
            if "suspicious_ip_flag" in fi.columns:
                fi["suspicious_ip_flag"] = fi["suspicious_ip_flag"].astype(str).str.lower().isin(["true", "1", "yes"])
            total_ips = int(fi.shape[0])
            susp_ips = int(fi[fi.get("suspicious_ip_flag", False) == True].shape[0])
        else:
            total_ips = 0
            susp_ips = 0
        st.metric("IPs analyzed", total_ips)
        st.metric("Suspicious IPs", susp_ips)
    with col2:
        if not fake_urls.empty:
            fu = fake_urls.copy()
            if "suspicious_url_flag" in fu.columns:
                fu["suspicious_url_flag"] = fu["suspicious_url_flag"].astype(str).str.lower().isin(["true", "1", "yes"])
            total_urls = int(fu.shape[0])
            susp_urls = int(fu[fu.get("suspicious_url_flag", False) == True].shape[0])
        else:
            total_urls = 0
            susp_urls = 0
        st.metric("URLs analyzed", total_urls)
        st.metric("Suspicious URLs", susp_urls)
    with col3:
        st.write("Latest charts from batch analysis")
        imgs = []
        for p in [PNG_STATUS, PNG_TOP_IPS, PNG_TOP_URLS, PNG_ERRORS, PNG_PEAK]:
            if os.path.exists(p):
                imgs.append(p)
        if imgs:
            st.image(imgs, caption=[os.path.basename(p) for p in imgs])
        else:
            st.info("No PNG charts found. Run scripts/visualize_results.py to generate charts.")

# Suspicious IPs Tab
with tabs[1]:
    st.subheader("Suspicious IPs")
    if fake_ips.empty:
        st.info("No IP data found in output/fake_ips. Run detection first.")
    else:
        # Filters
        left, right = st.columns([2, 1])
        with left:
            only_susp = st.checkbox("Show only suspicious", value=True, key="ips_only_susp")
        with right:
            min_req = st.number_input("Min requests", value=0, min_value=0, key="ips_min_req")
        max_rows = st.number_input("Max rows to display", value=1000, min_value=100, max_value=20000, step=100, key="ips_max_rows")
        df = fake_ips.copy()
        # Normalize booleans if read as strings
        for bcol in ["suspicious_ip_flag", "is_valid", "is_private_or_reserved", "freq_anomaly"]:
            if bcol in df.columns and df[bcol].dtype == object:
                df[bcol] = df[bcol].astype(str).str.lower().isin(["true", "1", "yes"]) 
        total_susp_dataset_ips = int(df[df.get("suspicious_ip_flag", False) == True].shape[0])
        if only_susp and "suspicious_ip_flag" in df.columns:
            df = df[df["suspicious_ip_flag"] == True]
        if "req_count" in df.columns:
            df = df[df["req_count"].fillna(0) >= min_req]
        # Sort
        sort_by = st.selectbox("Sort by", options=[c for c in ["req_count", "err_rate", "z_req_count"] if c in df.columns], key="ips_sort_by")
        df = df.sort_values(by=sort_by, ascending=False if sort_by != "err_rate" else True)
        df = df.head(int(max_rows))
        visible_susp_ips = int(df[df.get("suspicious_ip_flag", False) == True].shape[0])
        csi1, csi2 = st.columns(2)
        with csi1:
            st.metric("Suspicious in dataset (IPs)", total_susp_dataset_ips)
        with csi2:
            st.metric("Suspicious after filters (IPs)", visible_susp_ips)
        st.dataframe(df, width='stretch', hide_index=True, height=600)

# Suspicious URLs Tab
with tabs[2]:
    st.subheader("Suspicious URLs")
    if fake_urls.empty:
        st.info("No URL data found in output/fake_urls. Run detection first.")
    else:
        # Filters
        c1, c2, c3 = st.columns([2,1,1])
        with c1:
            endpoint_search = st.text_input("Filter endpoint contains", value="", key="urls_search")
        with c2:
            only_susp_url = st.checkbox("Show only suspicious", value=True, key="urls_only_susp")
        with c3:
            min_req_u = st.number_input("Min requests", value=0, min_value=0, key="urls_min_req")
        max_rows_u = st.number_input("Max rows to display", value=1000, min_value=100, max_value=20000, step=100, key="urls_max_rows")
        du = fake_urls.copy()
        for bcol in ["suspicious_url_flag", "freq_anomaly"]:
            if bcol in du.columns and du[bcol].dtype == object:
                du[bcol] = du[bcol].astype(str).str.lower().isin(["true", "1", "yes"]) 
        total_susp_dataset_urls = int(du[du.get("suspicious_url_flag", False) == True].shape[0])
        if endpoint_search:
            if "endpoint" in du.columns:
                du = du[du["endpoint"].astype(str).str.contains(endpoint_search, case=False, na=False)]
        if only_susp_url and "suspicious_url_flag" in du.columns:
            du = du[du["suspicious_url_flag"] == True]
        if "req_count" in du.columns:
            du = du[du["req_count"].fillna(0) >= min_req_u]
        sort_by_u = st.selectbox("Sort by", options=[c for c in ["req_count", "err_rate", "z_req_count", "heuristic_score"] if c in du.columns], key="urls_sort_by")
        du = du.sort_values(by=sort_by_u, ascending=False)
        du = du.head(int(max_rows_u))
        visible_susp_urls = int(du[du.get("suspicious_url_flag", False) == True].shape[0])
        csu1, csu2 = st.columns(2)
        with csu1:
            st.metric("Suspicious in dataset (URLs)", total_susp_dataset_urls)
        with csu2:
            st.metric("Suspicious after filters (URLs)", visible_susp_urls)
        st.dataframe(du, width='stretch', hide_index=True, height=600)

st.sidebar.header("Actions")
st.sidebar.write("- Run detection: python scripts/detect_anomalies.py\n- Generate charts: python scripts/visualize_results.py")
if st.sidebar.button("Reload data (clear cache)", key="btn_reload_cache"):
    try:
        if hasattr(st.cache_data, "clear"):
            st.cache_data.clear()
    except Exception:
        pass
    # Trigger rerun to reload fresh CSVs
    if hasattr(st, "rerun"):
        st.rerun()
    else:
        st.experimental_rerun()

# ------------------------------
# Live Intel Tab (safe stubs)
# ------------------------------
with tabs[3]:
    st.subheader("Live Intelligence (stubs)")
    cfg = configured_providers()
    if not has_any_intel():
        st.info("No live providers configured. Set environment variables like VT_API_KEY, IPINFO_TOKEN, GEOIP2_ACCOUNT_ID, GEOIP2_LICENSE_KEY.")
    else:
        st.success("At least one provider is configured: " + ", ".join([k for k, v in cfg.items() if v]))
    c1, c2 = st.columns(2)
    with c1:
        ip_in_live = st.text_input("Test IP lookup (stub)", value="", key="live_ip_lookup")
        if ip_in_live:
            ipq = ip_in_live.strip()
            if cfg.get("ipinfo"):
                st.json(lookup_ip_geo(ipq))
            else:
                st.json(lookup_ip_stub(ipq))
            do_ip_whois = st.checkbox("Include IP WHOIS", value=False, key="ip_do_whois")
            if do_ip_whois:
                st.json(lookup_ip_whois(ipq))
            do_ip_vt = st.checkbox("Include VirusTotal (IP)", value=False, key="ip_do_vt")
            if do_ip_vt:
                st.json(lookup_vt_ip(ipq))
            do_ip_score = st.checkbox("Compute IP risk score", value=True, key="ip_do_score")
            if do_ip_score:
                st.json(score_ip(ipq, use_live=True))
    with c2:
        url_in_live = st.text_input("Test URL lookup (stub)", value="", key="live_url_lookup")
        if url_in_live:
            u = url_in_live.strip()
            st.json(lookup_url_stub(u))
            do_domain_whois = st.checkbox("Include Domain WHOIS", value=False, key="domain_do_whois")
            if do_domain_whois:
                st.json(lookup_domain_whois(u))
            do_url_vt = st.checkbox("Include VirusTotal (URL)", value=False, key="url_do_vt")
            if do_url_vt:
                st.json(lookup_vt_url(u))
            do_url_score = st.checkbox("Compute URL risk score", value=True, key="url_do_score")
            if do_url_score:
                st.json(score_url(u, use_live=True))

# ------------------------------
# Live Monitor Tab (simulated stream)
# ------------------------------
with tabs[4]:
    st.subheader("Live Monitor (simulated)")
    if "live_events" not in st.session_state:
        st.session_state.live_events = []
        st.session_state.live_seen_keys = set()
        st.session_state.live_tail_pos = 0
        st.session_state.live_new_susp_ips = []

    # Source selection
    src = st.radio("Source", options=["Simulated", "Tail file"], horizontal=True, key="live_src")

    cA, cB, cC, cD = st.columns([1,1,1,2])
    with cA:
        batch = st.number_input("Batch size", min_value=1, max_value=50, value=5, step=1, key="live_batch")
    with cB:
        max_keep = st.number_input("Keep last", min_value=20, max_value=500, value=100, step=10, key="live_keep")
    with cC:
        if src == "Simulated":
            do_gen = st.button("Add simulated events", key="live_add")
        else:
            do_gen = st.button("Poll log once", key="live_poll")
    with cD:
        show_only_susp = st.checkbox("Show only suspicious", value=False, key="live_only_susp")
    cE, cF = st.columns([1,1])
    with cE:
        enrich = st.checkbox("Enrich with live risk", value=False, key="live_enrich")
    with cF:
        risk_thresh = st.number_input("Suspicious if risk >=", min_value=0.0, max_value=10.0, value=2.5, step=0.5, key="live_risk_thresh")

    def _heuristic_url(u: str) -> dict:
        s = u or ""
        sl = s.lower()
        many_digits = sum(c.isdigit() for c in s) >= 8
        susp_seq = any(x in sl for x in ["../", "%00", "%2e%2e", "<script", " union ", " select ", " drop ", " or 1=1", "--", ";--", "%3cscript"])
        qlen = len(s.split("?",1)[1]) if "?" in s else 0
        depth = len([p for p in s.split("?",1)[0].split("/") if p])
        score = (2.0 if susp_seq else 0.0) + (1.0 if qlen>150 else 0.0) + (0.5 if depth>6 else 0.0) + (0.5 if many_digits else 0.0)
        return {"heuristic_score": round(score,2), "suspicious": score>=1.5, "path_depth": depth, "query_len": qlen}

    if src == "Simulated":
        if do_gen:
            import random, time as _t
            sample_ips = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "185.220.101.1", "208.67.222.222"]
            sample_urls = ["/", "/login", "/wp-admin", "/search?q=test", "/../../etc/passwd", "/download?file=../../boot.ini", "/very/deep/path/with/lots/of/segments/index.php?id=12345678"]
            new_events = []
            new_susp_ips = []
            for i in range(int(batch)):
                is_ip = random.random() < 0.5
                ts = int(_t.time())
                if is_ip:
                    val = random.choice(sample_ips)
                    key = f"ip:{val}:{ts}"
                    evt = {"type": "ip", "value": val, "ts": ts, "suspicious": False}
                else:
                    val = random.choice(sample_urls)
                    key = f"url:{val}:{ts}"
                    info = _heuristic_url(val)
                    evt = {"type": "url", "value": val, "ts": ts, **info}
                if key not in st.session_state.live_seen_keys:
                    st.session_state.live_seen_keys.add(key)
                    if enrich:
                        try:
                            if evt["type"] == "ip":
                                r = score_ip(val, use_live=True)
                            else:
                                r = score_url(val, use_live=True)
                            evt["risk_score"] = r.get("risk_score")
                            evt["reasons"] = ", ".join(r.get("reasons", []))
                            evt["suspicious"] = bool(evt.get("suspicious", False) or (r.get("risk_score", 0.0) >= risk_thresh))
                        except Exception as _e:
                            evt["risk_score"] = None
                    if evt["type"] == "ip" and evt.get("suspicious"):
                        new_susp_ips.append(evt["value"])
                    new_events.append(evt)
            st.session_state.live_events = (new_events + st.session_state.live_events)[:int(max_keep)]
            st.session_state.live_new_susp_ips = new_susp_ips
    else:
        # Tail a local log file (Apache/Nginx-like). Regex focused on IP and request path.
        log_path = st.text_input("Log file to tail", value="data/access_log.txt", key="live_log_path")
        auto = st.checkbox("Auto-refresh (5s)", value=False, key="live_auto")
        # File status and tail controls
        exists = os.path.isfile(log_path)
        size = os.path.getsize(log_path) if exists else 0
        st.caption(f"File exists: {'yes' if exists else 'no'} | size: {size} bytes | tail pos: {st.session_state.live_tail_pos}")
        cst1, cst2 = st.columns(2)
        with cst1:
            if st.button("Reset tail to start", key="tail_reset_start"):
                st.session_state.live_tail_pos = 0
        with cst2:
            if st.button("Reset tail to end", key="tail_reset_end") and exists:
                try:
                    st.session_state.live_tail_pos = os.path.getsize(log_path)
                except Exception:
                    st.session_state.live_tail_pos = 0

        # If auto-refresh is on, poll on each refresh cycle
        do_poll = (do_gen or (auto and exists))
        if do_poll and exists:
            import time as _t, re as _re
            new_events = []
            new_susp_ips = []
            lines = []
            appended = 0
            try:
                with open(log_path, "rb") as f:
                    f.seek(st.session_state.live_tail_pos)
                    chunk = f.read()
                    st.session_state.live_tail_pos = f.tell()
                lines = chunk.decode(errors="ignore").splitlines()
                log_pat = _re.compile(r'(^\S+) - - \[(.*?)\] "(.*?)" (\d{3}) (\S+)')
                # Extract endpoint from request
                req_pat = _re.compile(r'^\w+\s+[^\s]+\s+HTTP', _re.I)
                now_ts = int(_t.time())
                for ln in lines[-int(batch):]:
                    m = log_pat.match(ln)
                    if not m:
                        continue
                    ip = m.group(1)
                    req = m.group(3)
                    # extract path from request line
                    try:
                        method, path, _proto = req.split(" ", 2)
                        endpoint = path
                    except Exception:
                        endpoint = None
                    if endpoint:
                        info = _heuristic_url(endpoint)
                        key = f"url:{endpoint}:{now_ts}"
                        evt = {"type": "url", "value": endpoint, "ts": now_ts, **info}
                    else:
                        key = f"ip:{ip}:{now_ts}"
                        evt = {"type": "ip", "value": ip, "ts": now_ts, "suspicious": False}
                    if key not in st.session_state.live_seen_keys:
                        st.session_state.live_seen_keys.add(key)
                        if enrich:
                            try:
                                if evt["type"] == "ip":
                                    r = score_ip(evt["value"], use_live=True)
                                else:
                                    r = score_url(evt["value"], use_live=True)
                                evt["risk_score"] = r.get("risk_score")
                                evt["reasons"] = ", ".join(r.get("reasons", []))
                                evt["suspicious"] = bool(evt.get("suspicious", False) or (r.get("risk_score", 0.0) >= risk_thresh))
                            except Exception as _e:
                                evt["risk_score"] = None
                        if evt["type"] == "ip" and evt.get("suspicious"):
                            new_susp_ips.append(evt["value"]) 
                        new_events.append(evt)
                        appended += 1
            except Exception as e:
                st.error(f"Tail error: {e}")
                new_events = []
            if new_events:
                st.session_state.live_events = (new_events + st.session_state.live_events)[:int(max_keep)]
            st.session_state.live_new_susp_ips = new_susp_ips
            polled_len = len(lines) if isinstance(lines, list) else 0
            st.caption(f"Polled lines: {polled_len} | Appended events: {appended}")
        if auto:
            st.caption("Auto-refreshing every 5 seconds…")
            time.sleep(5)
            if hasattr(st, "rerun"):
                st.rerun()
            else:
                st.experimental_rerun()

    df_live = pd.DataFrame(st.session_state.live_events)
    if not df_live.empty and show_only_susp and "suspicious" in df_live.columns:
        df_live = df_live[df_live["suspicious"] == True]
    if df_live.empty:
        st.info("No live events yet. Click 'Add simulated events'.")
    else:
        st.dataframe(df_live, hide_index=True, height=400, width='stretch')
        if st.session_state.get("live_new_susp_ips"):
            st.error("New suspicious IPs: " + ", ".join(sorted(set(st.session_state.live_new_susp_ips))))
        elif "suspicious" in df_live.columns and df_live["suspicious"].any():
            st.warning("New suspicious activity detected in latest batch.")

# ------------------------------
# Validate Tab (single IP/URL)
# ------------------------------
with tabs[5]:
    st.subheader("Validate Single IP / URL")

    def check_ip(ip_str: str):
        result = {
            "input": ip_str,
            "is_valid": False,
            "is_private_or_reserved": False,
            "reason": "",
        }
        if not ip_str:
            result["reason"] = "Empty input"
            return result
        try:
            obj = ip_address(ip_str)
            result["is_valid"] = True
            result["is_private_or_reserved"] = bool(
                obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_link_local or obj.is_multicast
            )
            return result
        except Exception as e:
            result["reason"] = f"Invalid IP format"
            return result

    def _normalize_to_path_query(s: str) -> str:
        """Take a full URL or path and return normalized path+query string that matches dataset `endpoint` style."""
        if not s:
            return ""
        s = s.strip()
        # If full URL, extract path+query
        try:
            pr = urlparse(s)
            if pr.scheme and pr.netloc:
                pathq = pr.path or "/"
                if pr.query:
                    pathq = f"{pathq}?{pr.query}"
            else:
                pathq = s
        except Exception:
            pathq = s
        # URL-decode and normalize multiple slashes and trailing slash
        pathq = unquote(pathq)
        # collapse multiple slashes in path part only
        if "?" in pathq:
            p, q = pathq.split("?", 1)
            p = re.sub(r"/+", "/", p)
            pathq = f"{p}?{q}"
        else:
            pathq = re.sub(r"/+", "/", pathq)
        # remove trailing slash except root
        if "?" in pathq:
            p, q = pathq.split("?", 1)
            if p.endswith("/") and p != "/":
                p = p[:-1]
            pathq = f"{p}?{q}" if q else p
        else:
            if pathq.endswith("/") and pathq != "/":
                pathq = pathq[:-1]
        return pathq

    def check_url(url_path: str):
        # Analyze text heuristics and also return normalized path+query for dataset matching
        s = url_path or ""
        s_l = s.lower()
        # metrics
        letters = re.sub(r"[^A-Za-z]", "", s)
        uppers = re.sub(r"[^A-Z]", "", s)
        upper_ratio = (len(uppers) / len(letters)) if len(letters) > 0 else 0.0
        many_digits = len(re.sub(r"[^0-9]", "", s)) >= 8
        # path and query
        norm_pathq = _normalize_to_path_query(s)
        path_only = norm_pathq.split("?", 1)[0]
        parts = [p for p in path_only.split("/") if p]
        path_depth = len(parts)
        query_len = len(norm_pathq.split("?", 1)[1]) if "?" in norm_pathq else 0
        # suspicious sequences
        susp = any(
            x in s_l for x in [
                "../", "%00", "%2e%2e", "<script", " union ", " select ", " drop ", " or 1=1",
                "--", ";--", "%3cscript", " onerror=", " onload=", "%3ciframe"
            ]
        )
        # heuristic score (aligns with detect_anomalies)
        heuristic = (
            (2.0 if susp else 0.0)
            + (1.0 if query_len > 150 else 0.0)
            + (0.5 if path_depth > 6 else 0.0)
            + (0.5 if upper_ratio > 0.6 else 0.0)
            + (0.5 if many_digits else 0.0)
        )
        suspicious_flag = heuristic >= 1.5
        return {
            "input": url_path,
            "normalized_endpoint": norm_pathq,
            "path_depth": path_depth,
            "query_len": query_len,
            "upper_ratio": round(upper_ratio, 3),
            "many_digits": many_digits,
            "susp_seq": susp,
            "heuristic_score": round(heuristic, 2),
            "suspicious_url_flag": suspicious_flag,
        }

    c_ip, c_url = st.columns(2)
    with c_ip:
        st.write("IP Address Check")
        ip_in = st.text_input("Enter IP", value="", key="validate_ip")
        if ip_in:
            r = check_ip(ip_in.strip())
            st.json(r)
            # Cross-check in fake_ips
            if not fake_ips.empty and "ip" in fake_ips.columns:
                ip_matches = fake_ips[fake_ips["ip"].astype(str) == ip_in.strip()]
                if not ip_matches.empty:
                    st.caption("Match found in suspicious IPs table:")
                    st.dataframe(ip_matches.head(100), width='stretch', hide_index=True, height=300)
                else:
                    st.caption("No exact match found in scored IPs.")
            # Downloads
            ip_json = pd.DataFrame([r]).to_json(orient="records", indent=2)
            st.download_button("Download IP check (JSON)", data=ip_json, file_name="ip_check.json", mime="application/json", key="dl_ip_json")
            if not fake_ips.empty and "ip" in fake_ips.columns:
                st.download_button(
                    "Download matching IP rows (CSV)",
                    data=(fake_ips[fake_ips["ip"].astype(str) == ip_in.strip()]).to_csv(index=False),
                    file_name="ip_matches.csv",
                    mime="text/csv",
                    key="dl_ip_csv",
                )
    with c_url:
        st.write("URL/Path Check")
        url_in = st.text_input("Enter URL path or full URL", value="", key="validate_url")
        use_contains = st.checkbox("Match endpoints by contains if exact not found", value=True, key="validate_url_contains")
        if url_in:
            r2 = check_url(url_in.strip())
            st.json(r2)
            # Cross-check in fake_urls
            if not fake_urls.empty and "endpoint" in fake_urls.columns:
                norm = r2.get("normalized_endpoint", url_in.strip())
                exact = fake_urls[fake_urls["endpoint"].astype(str) == norm]
                if not exact.empty:
                    st.caption("Exact match found in suspicious URLs table:")
                    st.dataframe(exact.head(100), width='stretch', hide_index=True, height=300)
                elif use_contains:
                    contains = fake_urls[fake_urls["endpoint"].astype(str).str.contains(re.escape(norm), case=False, na=False)]
                    if not contains.empty:
                        st.caption("Contains match in suspicious URLs table:")
                        st.dataframe(contains.head(100), width='stretch', hide_index=True, height=300)
                    else:
                        st.caption("No match found in scored URLs.")
                else:
                    st.caption("No exact match found in scored URLs.")
            # Downloads
            url_json = pd.DataFrame([r2]).to_json(orient="records", indent=2)
            st.download_button("Download URL check (JSON)", data=url_json, file_name="url_check.json", mime="application/json", key="dl_url_json")
            if not fake_urls.empty and "endpoint" in fake_urls.columns:
                # prefer exact rows; else contains rows
                dl_df = pd.DataFrame()
                if not fake_urls.empty:
                    dl_df = fake_urls[fake_urls["endpoint"].astype(str) == norm]
                    if dl_df.empty and use_contains:
                        dl_df = fake_urls[fake_urls["endpoint"].astype(str).str.contains(re.escape(norm), case=False, na=False)]
                if not dl_df.empty:
                    st.download_button(
                        "Download matching URL rows (CSV)",
                        data=dl_df.to_csv(index=False),
                        file_name="url_matches.csv",
                        mime="text/csv",
                        key="dl_url_csv",
                    )
