from pyspark.sql import SparkSession
from pyspark.sql.functions import (
    col,
    count,
    desc,
    regexp_extract,
    when,
    regexp_replace,
    to_timestamp,
    date_format,
    hour,
    sum as _sum,
    avg as _avg,
    min as _min,
    max as _max,
)

print("🚀 Starting analysis script...")

import argparse
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--input", default="output/clean_logs")
parser.add_argument("--driver-memory", default="4g")
parser.add_argument("--outdir", default="output")
parser.add_argument("--save", action="store_true", help="Save result tables to CSV in outdir")
args = parser.parse_args()

# Ensure we don't load external Spark that may mismatch wheel
os.environ.pop("SPARK_HOME", None)
# Ensure PySpark uses this Python interpreter
os.environ["PYSPARK_PYTHON"] = sys.executable
os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable

# Initialize Spark
spark = (
    SparkSession.builder
    .appName("Web Log Analysis")
    .config("spark.driver.memory", args.driver_memory)
    .config("spark.pyspark.python", sys.executable)
    .config("spark.pyspark.driver.python", sys.executable)
    .config("spark.executorEnv.PYSPARK_PYTHON", sys.executable)
    .getOrCreate()
)

print("✅ Spark session started")

# ✅ Load the cleaned Parquet file (NOT the raw text file)
print(f"📂 Loading cleaned data from: {args.input}")
df = spark.read.parquet(args.input)

print("📊 Data Schema:")
df.printSchema()

print(f"✅ Total records loaded: {df.count():,}")

# 🔹 Derived columns
df = (
    df
    # endpoint and method from request line
    .withColumn("endpoint", regexp_extract(col("request"), r'^\w+\s+([^\s]+)\s+HTTP', 1))
    .withColumn("method", regexp_extract(col("request"), r'^(\w+)', 1))
    # normalize content size (handle '-')
    .withColumn("content_size_int", when(col("content_size") == "-", 0)
                .otherwise(regexp_replace(col("content_size"), "[^0-9]", "").cast("long")))
    # parse timestamp to Spark TimestampType
    .withColumn("ts", to_timestamp(col("timestamp"), "dd/MMM/yyyy:HH:mm:ss Z"))
    .withColumn("hour_bucket", date_format(col("ts"), "yyyy-MM-dd HH:00"))
)

# 1️⃣ Top 10 Most Visited URLs
print("\n🌐 Top 10 Most Visited URLs:")
top_urls = df.groupBy("endpoint").count().orderBy(desc("count")).limit(10)
top_urls.show(truncate=False)

# 2️⃣ Top 10 Active IP Addresses
print("\n💻 Top 10 Active IPs:")
top_ips = df.groupBy("ip").count().orderBy(desc("count")).limit(10)
top_ips.show(truncate=False)

# 3️⃣ HTTP Status Code Distribution
print("\n📋 Status Code Distribution:")
status_dist = df.groupBy("status").count().orderBy(desc("count"))
status_dist.show(50)

# 4️⃣ Top 5 Error URLs (status >= 400)
print("\n🚨 Top 5 Error URLs:")
error_urls = df.filter(col("status") >= 400) \
  .groupBy("endpoint").count().orderBy(desc("count")).limit(5)
error_urls.show(truncate=False)

# 5️⃣ Peak traffic hours
print("\n⏰ Peak Traffic Hours:")
peak_hours = df.groupBy("hour_bucket").count().orderBy(desc("count")).limit(10)
peak_hours.show(truncate=False)

# 6️⃣ HTTP methods usage
print("\n🧭 HTTP Methods Usage:")
method_usage = df.groupBy("method").count().orderBy(desc("count"))
method_usage.show(truncate=False)

# 7️⃣ Bytes served stats
print("\n📦 Bytes Served (total/avg):")
bytes_stats = df.agg(
    _sum("content_size_int").alias("total_bytes"),
    _avg("content_size_int").alias("avg_bytes")
)
bytes_stats.show(truncate=False)

# 8️⃣ Usage summary
print("\n🧾 Usage Summary:")
summary_row = df.agg(
    count("*").alias("total_requests"),
    _min("ts").alias("start_time"),
    _max("ts").alias("end_time")
).collect()[0]
unique_ips = df.select("ip").distinct().count()
print(f"Total requests: {summary_row['total_requests']:,}")
print(f"Unique IPs: {unique_ips:,}")
print(f"Time range: {summary_row['start_time']} to {summary_row['end_time']}")

# Optional: save results
if args.save:
    out = args.outdir
    print(f"\n💾 Saving results to: {out}")
    (top_urls.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/top_urls"))
    (top_ips.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/top_ips"))
    (status_dist.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/status_distribution"))
    (error_urls.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/error_urls"))
    (peak_hours.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/peak_hours"))
    (method_usage.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/method_usage"))
    (bytes_stats.coalesce(1).write.mode("overwrite").option("header", True).csv(f"{out}/bytes_stats"))

spark.stop()
print("✅ Analysis completed successfully!")
