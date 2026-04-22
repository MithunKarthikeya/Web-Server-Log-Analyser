import os
import pandas as pd
import matplotlib.pyplot as plt
from pyspark.sql import SparkSession
from pyspark.sql.functions import col, count, desc, regexp_extract, to_timestamp, date_format
import argparse

import sys
from matplotlib.ticker import StrMethodFormatter

parser = argparse.ArgumentParser()
parser.add_argument("--input", default="output/clean_logs")
parser.add_argument("--outdir", default="output")
parser.add_argument("--driver-memory", default="4g")
parser.add_argument("--only-status", action="store_true")
args = parser.parse_args()

# Initialize Spark (Windows-safe): avoid external SPARK_HOME and force current Python
os.environ.pop("SPARK_HOME", None)
os.environ["PYSPARK_PYTHON"] = sys.executable
os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable

spark = (
    SparkSession.builder
    .appName("Web Log Visualization")
    .config("spark.driver.memory", args.driver_memory)
    .config("spark.pyspark.python", sys.executable)
    .config("spark.pyspark.driver.python", sys.executable)
    .config("spark.executorEnv.PYSPARK_PYTHON", sys.executable)
    .getOrCreate()
)

print("Spark Session Started for Visualization")

# Load cleaned Parquet data
data_path = args.input

df = spark.read.parquet(data_path)
print(f"Total records loaded: {df.count():,}")

# Ensure endpoint exists by extracting from request
df = df.withColumn("endpoint", regexp_extract(col("request"), r'^\w+\s+([^\s]+)\s+HTTP', 1))
# Derive hour bucket for peak traffic chart
df = df.withColumn("ts", to_timestamp(col("timestamp"), "dd/MMM/yyyy:HH:mm:ss Z"))
df = df.withColumn("hour_bucket", date_format(col("ts"), "yyyy-MM-dd HH:00"))

# Create output folder if not present
os.makedirs(args.outdir, exist_ok=True)

# Helper: Safe Plot Function
def safe_plot(data, title, xlabel, ylabel, filename, kind="bar", color="skyblue", log_scale=False):
    plt.figure(figsize=(10, 6))
    if data.empty:
        plt.text(0.5, 0.5, "No data available", ha="center", va="center", fontsize=14, color="red")
        plt.title(title)
    else:
        data.plot(kind=kind, color=color)
        plt.title(title)
        plt.xlabel(xlabel)
        plt.ylabel(ylabel)
        plt.xticks(rotation=45, ha='right')
        ax = plt.gca()
        if log_scale:
            ax.set_yscale('log')
            ax.yaxis.set_major_formatter(StrMethodFormatter('{x:,.0f}'))
        else:
            ax.ticklabel_format(style='plain', axis='y')
            ax.yaxis.set_major_formatter(StrMethodFormatter('{x:,.0f}'))
        plt.tight_layout()
    plt.savefig(os.path.join(args.outdir, filename))
    plt.close()
    print(f"Saved: {os.path.join(args.outdir, filename)}")

# If only status distribution is requested, compute and exit early
if args.only_status:
    status_dist_s = (
        df.groupBy("status").count().orderBy(desc("count"))
    )
    status_dist = status_dist_s.toPandas()
    safe_plot(
        status_dist.set_index("status")["count"],
        title="HTTP Status Code Distribution",
        xlabel="Status Code",
        ylabel="Frequency (Log Scale)",
        filename="status_distribution.png",
        color="green",
        log_scale=True
    )
    spark.stop()
    print("Visualization Completed Successfully!")
    sys.exit(0)

# 🔹 1. Top 10 Most Visited URLs (aggregate in Spark, then collect small result)
top_urls_s = (
    df.groupBy("endpoint").count().orderBy(desc("count")).limit(10)
)
top_urls = top_urls_s.toPandas()
safe_plot(
    top_urls.set_index("endpoint")["count"],
    title="Top 10 Most Visited URLs",
    xlabel="URL Endpoint",
    ylabel="Visit Count",
    filename="top_urls.png",
    color="teal"
)

# 🔹 2. Top 10 Most Active IP Addresses
top_ips_s = (
    df.groupBy("ip").count().orderBy(desc("count")).limit(10)
)
top_ips = top_ips_s.toPandas()
safe_plot(
    top_ips.set_index("ip")["count"],
    title="Top 10 Active IP Addresses",
    xlabel="IP Address",
    ylabel="Request Count",
    filename="top_ips.png",
    color="orange"
)

# 🔹 3. Status Code Distribution (few categories, safe to collect)
status_dist_s = (
    df.groupBy("status").count().orderBy(desc("count"))
)
status_dist = status_dist_s.toPandas()
safe_plot(
    status_dist.set_index("status")["count"],
    title="📋 HTTP Status Code Distribution",
    xlabel="Status Code",
    ylabel="Frequency (Log Scale)",
    filename="status_distribution.png",
    color="green",
    log_scale=True
)

# 🔹 4. Top 5 Error-Generating URLs (status >= 400)
error_urls_s = (
    df.filter(col("status") >= 400)
    .groupBy("endpoint").count().orderBy(desc("count")).limit(5)
)
error_urls = error_urls_s.toPandas()
safe_plot(
    error_urls.set_index("endpoint")["count"],
    title="Top 5 Error-Generating URLs",
    xlabel="URL Endpoint",
    ylabel="Error Count",
    filename="error_urls.png",
    color="crimson"
)

# 🔹 5. Peak Traffic Hours
peak_hours_s = (
    df.groupBy("hour_bucket").count().orderBy("hour_bucket")
)
peak_hours = peak_hours_s.toPandas()
if not peak_hours.empty:
    peak_hours = peak_hours.sort_values(by="hour_bucket")
safe_plot(
    peak_hours.set_index("hour_bucket")["count"],
    title="Peak Traffic by Hour",
    xlabel="Hour",
    ylabel="Requests",
    filename="peak_hours.png",
    kind="line",
    color="steelblue"
)


spark.stop()
print("Visualization Completed Successfully!")
