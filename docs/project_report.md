# Web Log Analyzer – Project Report

## Objective
Analyze large-scale web server logs using Apache Spark (Python) and produce actionable insights and charts:
- Most visited pages
- Top users/IPs
- Peak traffic hours
- Error frequency (404, 500, etc.)
- Usage statistics (bytes, methods, totals)

## Technologies
- Language: Python
- Big Data: Apache Spark (local mode and Hadoop/YARN mode)
- Cluster: Hadoop 3.3.x (HDFS + YARN)
- Visualization: Matplotlib, Streamlit (dashboard)
- Live intel: requests (VirusTotal, ipinfo), optional ipwhois, python-whois
- Storage formats: Text (raw), Parquet (cleaned), CSV (scored tables)

## Dataset
- Cleaned Parquet (local): `output/clean_logs`
- Cleaned Parquet (HDFS): `hdfs://localhost:9000/projects/weblog/clean_logs`
- Anomaly CSVs (HDFS): `hdfs://localhost:9000/projects/weblog/output/{fake_ips,fake_urls}`

## What you implemented
1. Cleaning and conversion (Spark)
   - Parse Apache/Nginx logs with regex
   - Extract fields: `ip`, `timestamp`, `request`, `status`, `content_size`
   - Save to Parquet for fast analytics
   - Windows-safe overwrite using temp-dir then move

2. Analysis (Spark)
   - Top URLs, Top IPs, Status code distribution
   - Top error URLs (status ≥ 400)
   - Peak traffic hours, HTTP methods usage
   - Bytes served (total/avg) and usage summary
   - Optional CSV export of result tables

3. Visualization (Matplotlib)
   - PNG charts: `top_urls.png`, `top_ips.png`, `status_distribution.png`, `error_urls.png`, `peak_hours.png`
   - Spark aggregates → small Pandas frames → safe plotting

4. Anomaly detection (Spark)
   - Suspicious IPs/URLs via z-score frequency anomalies + string/behavior heuristics
   - Outputs compact CSVs under `output/fake_ips` and `output/fake_urls`

5. Dashboard (Streamlit)
   - Overview (charts + metrics)
   - Suspicious IPs / URLs tables with filters
   - Live Intelligence: on-demand IP/URL lookups (ipinfo, VirusTotal, WHOIS) with caching
   - Live Monitor: simulate or tail log → optional risk scoring → alerts
   - Validate: single IP/URL checks with downloads

6. Optional Geo enrichment
   - Batch adds `country` to logs using MaxMind GeoLite2 (local .mmdb)

7. Tooling and docs
   - `requirements.txt`, `README.md`, this report

## File-by-file overview
- `scripts/load_logs.py`
  - Args: `--input`, `--output`, `--driver-memory`
  - Reads raw text logs, parses via regex, writes cleaned Parquet
  - Writes to a temporary directory, then atomically replaces final path (Windows-safe)

- `scripts/analyze_logs.py`
  - Args: `--input`, `--driver-memory`, `--outdir`, `--save`
  - Derives `endpoint`, `method`, normalized `content_size`, parsed timestamp `ts`, `hour_bucket`
  - Computes: top URLs, top IPs, status distribution, top errors, peak hours, method usage, bytes stats, usage summary
  - Optional CSV export when `--save` is used

- `scripts/visualize_results.py`
  - Args: `--input`, `--outdir`, `--driver-memory`
  - Aggregates in Spark, converts small results to Pandas, and saves PNG charts
  - Charts: top URLs, top IPs, status distribution, error URLs, peak hours

- `scripts/detect_anomalies.py`
  - Args: `--input`, `--outdir`, `--driver-memory`, `--zscore`, `--mad_mult`
  - Flags suspicious IPs/URLs using z-score and string/behavioral heuristics
  - Writes compact CSV outputs under `output/fake_ips` and `output/fake_urls`

- `scripts/preview_logs.py`
  - Prints first 5 raw log lines with robust path resolution

- `scripts/log_analysis.py`, `test_spark.py`
  - Spark sanity checks (session startup/version)

- `scripts/dashboard.py`
  - Streamlit app with tabs: Overview, Suspicious IPs, Suspicious URLs, Live Intel, Live Monitor, Validate
  - Loads PNG charts and CSVs from `output/` and renders interactive views

- `scripts/live_intel.py`
  - Provider helpers and caching for:
    - ipinfo (GeoIP city/region/country), VirusTotal (IP/URL), optional WHOIS
  - Risk scoring utilities: `score_ip`, `score_url`

- `scripts/enrich_geo.py`
  - Args: `--input`, `--output`, `--geolite`, `--driver-memory`, `--partitions`
  - Resolves IP → country via local GeoLite2 database and joins back to the dataset

## Architecture (simple)

```
          Raw Access Logs (text)
                    |
                    v
          load_logs.py  (Spark regex parse → Parquet)
                    |
                    v
          output/clean_logs (Parquet)
           |           |                   
           |           +--> analyze_logs.py (Spark summaries → console/CSV)
           |           
           +--> visualize_results.py (Spark agg → PNG charts)
           |
           +--> detect_anomalies.py (Spark features+z-score → fake_ips/ fake_urls CSV)
           |
           +--> enrich_geo.py (optional) (add country → output/clean_logs_geo)

          dashboard.py (Streamlit)
           - Overview: reads PNGs
           - Suspicious IPs/URLs: reads CSVs
           - Live Intel: ipinfo/VT/WHOIS (on-demand)
           - Live Monitor: simulate or tail log → optional risk scoring → alerts
           - Validate: single IP/URL checks with downloads
```

## How to run (PowerShell, end-to-end)
1) Create and activate venv, install dependencies
```
python -m venv venv
.\n+venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

2) Java 17 in PATH (one-time per session if needed)
```
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
java -version
```

3) Clean and convert raw logs to Parquet
```
python .\scripts\load_logs.py --input data/access_log.txt --output output/clean_logs --driver-memory 4g
```

4) Analyze (console summaries, optional CSVs)
```
python .\scripts\analyze_logs.py --input output/clean_logs --driver-memory 4g
python .\scripts\analyze_logs.py --input output/clean_logs --driver-memory 4g --save --outdir output/analysis
```

5) Generate charts
```
python .\scripts\visualize_results.py --input output/clean_logs --outdir output --driver-memory 4g
```

6) Detect anomalies
```
python .\scripts\detect_anomalies.py --input output/clean_logs --outdir output --driver-memory 4g
```

7) (Optional) Geo enrichment (requires local GeoLite2 Country .mmdb)
```
python -m pip install geoip2
python .\scripts\enrich_geo.py --input output/clean_logs --output output/clean_logs_geo --geolite "C:\\Path\\GeoLite2-Country.mmdb" --driver-memory 4g
```

8) Dashboard (charts, tables, live intel, live monitor, validate)
```
# set providers in the same terminal (optional but recommended)
$env:VT_API_KEY = "<your_vt_key>"
$env:IPINFO_TOKEN = "<your_ipinfo_token>"
$env:GEOIP2_ACCOUNT_ID = "<your_account_id>"   # optional banner-only
$env:GEOIP2_LICENSE_KEY = "<your_license_key>" # optional banner-only

streamlit run scripts\dashboard.py
```

9) In the dashboard
- Overview: confirm charts render from `output/`
- Suspicious IPs/URLs: explore CSVs under `output/fake_*`
- Live Intelligence: type an IP/URL, tick VirusTotal/WHOIS to see real outputs
- Live Monitor: choose Simulated and click "Add simulated events", or Tail file and enable Auto-refresh; toggle "Enrich with live risk" and adjust threshold

---

## How to run on Hadoop/YARN (Windows)

- **Prereqs**
  - Spark 3.5.7 installed (matches PySpark 3.5.7 in venv)
  - Hadoop 3.3.x HDFS and YARN running
  - Env: set `HADOOP_CONF_DIR`/`YARN_CONF_DIR` to Hadoop `etc\hadoop`
  - Stage Spark jars to HDFS: `hdfs dfs -mkdir -p /spark/jars` then `hdfs dfs -put -f %SPARK_HOME%\jars\* /spark/jars/`

- **Common submit flags**
  - `--master yarn --deploy-mode client`
  - `--conf spark.yarn.jars=hdfs://localhost:9000/spark/jars/*`
  - Pin Python: `--conf spark.pyspark.python="%PYEXE%" --conf spark.pyspark.driver.python="%PYEXE%" --conf spark.executorEnv.PYSPARK_PYTHON="%PYEXE%"`

- **Load logs → Parquet (HDFS)**
```
set "PYEXE=%CD%\venv\Scripts\python.exe"
spark-submit ^
  --master yarn ^
  --deploy-mode client ^
  --conf spark.yarn.jars=hdfs://localhost:9000/spark/jars/* ^
  --conf spark.pyspark.python="%PYEXE%" ^
  --conf spark.pyspark.driver.python="%PYEXE%" ^
  --conf spark.executorEnv.PYSPARK_PYTHON="%PYEXE%" ^
  scripts\load_logs.py ^
  --input hdfs://localhost:9000/projects/weblog/data/access_log.txt ^
  --output hdfs://localhost:9000/projects/weblog/clean_logs
```

- **Detect anomalies (CSV in HDFS)**
```
spark-submit ^
  --master yarn ^
  --deploy-mode client ^
  --conf spark.yarn.jars=hdfs://localhost:9000/spark/jars/* ^
  --conf spark.pyspark.python="%PYEXE%" ^
  --conf spark.pyspark.driver.python="%PYEXE%" ^
  --conf spark.executorEnv.PYSPARK_PYTHON="%PYEXE%" ^
  --conf spark.sql.shuffle.partitions=200 ^
  scripts\detect_anomalies.py ^
  --input hdfs://localhost:9000/projects/weblog/clean_logs ^
  --outdir hdfs://localhost:9000/projects/weblog/output
```

- **Visualize (PNGs saved locally)**
```
spark-submit ^
  --master yarn ^
  --deploy-mode client ^
  --conf spark.yarn.jars=hdfs://localhost:9000/spark/jars/* ^
  --conf spark.pyspark.python="%PYEXE%" ^
  --conf spark.pyspark.driver.python="%PYEXE%" ^
  --conf spark.executorEnv.PYSPARK_PYTHON="%PYEXE%" ^
  scripts\visualize_results.py ^
  --input hdfs://localhost:9000/projects/weblog/clean_logs ^
  --outdir output
```

- **Fetch results from HDFS and open dashboard**
```
hdfs dfs -get -f /projects/weblog/output output
streamlit run scripts\dashboard.py
```

- **Check HDFS**
```
hdfs dfs -ls /projects/weblog/clean_logs
hdfs dfs -ls /projects/weblog/output/fake_ips
hdfs dfs -ls /projects/weblog/output/fake_urls
```

## Outputs
- Parquet: `output/clean_logs` (and optionally `output/clean_logs_geo`)
- Charts (PNG) in `output/`: `top_urls.png`, `top_ips.png`, `status_distribution.png`, `error_urls.png`, `peak_hours.png`
- Analysis tables (optional): `output/analysis/` when `--save` is used
- Anomaly outputs: `output/fake_ips/` and `output/fake_urls/` (CSV)

## Notes & decisions
- PySpark on Windows may show benign warnings about `python3`; safe to ignore if jobs run
- Use `python -m pip ...` to avoid `pip.exe` launcher path issues after copying folders
- Prefer `substring_index` over dynamic `substring` positions in Spark to avoid Column-iterable errors (fixed in anomalies script)
- Emojis in chart titles can raise font warnings; remove if preferred

## Latest run snapshot
- Total records: 9,910,627
- Unique IPs: 248,102
- Time range: 2019-01-22 05:56:14 to 2019-01-26 19:08:15
- Top endpoint example: `/settings/logo` (≈335,474 requests)
- Top IP example: `66.249.66.194` (≈344,088 requests)
- Status highlights (top): 200=9,163,519; 404=101,428; 500=3,025
- Bytes served: total=123,337,155,004; avg≈12,444.94
- Charts generated to `output/`; anomalies to `output/fake_ips` and `output/fake_urls`

## Completion status
- Core pipeline complete and validated
- Visualizations and anomaly detection outputs generated
- Dashboard operational (Overview, Suspicious IPs/URLs, Live Intel, Live Monitor, Validate)
- Optional geo enrichment documented and supported
