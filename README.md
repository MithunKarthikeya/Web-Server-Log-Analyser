# Web Log Analyzer (Spark)

Analyze large Apache/Nginx web server logs using Apache Spark. Includes cleaning to Parquet, summary analytics, and visualization.

## Prerequisites
- Python 3.9+
- Java 8+ (required by Spark)
- Windows PowerShell or bash

## Setup
```powershell
# From project root
python -m venv venv
./venv/Scripts/Activate.ps1
pip install -r requirements.txt
```

If Spark is not auto-detected, install a local Spark or set `SPARK_HOME` (findspark is included and may help find local Spark).

## Data
- Place raw log file at `data/access_log.txt` (default), or pass a custom path via `--input`.
- Example log format assumed (Common/Combined base):
  `127.0.0.1 - - [24/Apr/2024:13:22:35 +0000] "GET /index.html HTTP/1.1" 200 1024`

## 1) Clean and convert logs to Parquet
```powershell
python .\scripts\load_logs.py --input data/access_log.txt --output output/clean_logs --driver-memory 4g
```
- Arguments:
  - `--input`: path or HDFS URI of raw logs
  - `--output`: destination directory for Parquet
  - `--driver-memory`: Spark driver memory (e.g., 4g, 8g)

## 2) Analyze with Spark and print summaries
```powershell
python .\scripts\analyze_logs.py --input output/clean_logs --driver-memory 4g
```
Prints:
- Top URLs
- Top IPs
- Status code distribution
- Top error URLs

## 3) Generate visualizations
```powershell
python .\scripts\visualize_results.py --input output/clean_logs --outdir output --driver-memory 4g
```
Outputs:
- `output/top_urls.png`
- `output/top_ips.png`
- `output/status_distribution.png`
- `output/error_urls.png`
- `output/peak_hours.png`

## Optional: Preview raw log file
```powershell
python .\scripts\preview_logs.py
```

## Running on Hadoop/YARN
- Use HDFS paths for input/output, e.g. `hdfs://namenode:8020/path/access_log.txt`
- Prefer `spark-submit` on the cluster:
```bash
spark-submit --master yarn --deploy-mode client scripts/load_logs.py \
  --input hdfs://namenode:8020/path/access_log.txt \
  --output hdfs://namenode:8020/path/clean_logs \
  --driver-memory 4g

spark-submit --master yarn --deploy-mode client scripts/analyze_logs.py \
  --input hdfs://namenode:8020/path/clean_logs \
  --driver-memory 4g

spark-submit --master yarn --deploy-mode client scripts/visualize_results.py \
  --input hdfs://namenode:8020/path/clean_logs \
  --outdir hdfs://namenode:8020/path/output_plots \
  --driver-memory 4g
```
If saving plots to HDFS is not desired, set `--outdir` to a local path and run the visualization on a node with a local filesystem.

## Performance tips
- Set `spark.sql.shuffle.partitions` to increase parallelism:
```python
spark.conf.set("spark.sql.shuffle.partitions", "200")
```
- Increase `--driver-memory` for large collections.
- Ensure logs match the regex in `load_logs.py` or update it for your format.

## Notes
- Scripts now accept CLI arguments via argparse; defaults maintain original behavior.
- Visualization derives `endpoint` from the `request` field before plotting.
