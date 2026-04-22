from pyspark.sql import SparkSession
from pyspark.sql.functions import regexp_extract

import argparse
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--input", default="data/access_log.txt")
parser.add_argument("--output", default="output/clean_logs")
parser.add_argument("--driver-memory", default="4g")
args = parser.parse_args()

# Ensure we don't accidentally pick up a mismatched external Spark via SPARK_HOME
os.environ.pop("SPARK_HOME", None)

# Ensure PySpark uses this Python interpreter (Windows-safe)
os.environ["PYSPARK_PYTHON"] = sys.executable
os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable

spark = (
    SparkSession.builder
    .appName("Load and Clean Web Logs")
    .config("spark.driver.memory", args.driver_memory)
    .config("spark.pyspark.python", sys.executable)
    .config("spark.pyspark.driver.python", sys.executable)
    .config("spark.executorEnv.PYSPARK_PYTHON", sys.executable)
    .getOrCreate()
)

print("Spark session started")

# Load raw Apache log file
raw_logs = spark.read.text(args.input)

print(f"Loaded {raw_logs.count():,} raw log lines")

# Regex pattern for Apache log format
log_pattern = r'(^\S+) - - \[(.*?)\] "(.*?)" (\d{3}) (\S+)'

# Extract columns using regex
logs_df = raw_logs.select(
    regexp_extract('value', log_pattern, 1).alias('ip'),
    regexp_extract('value', log_pattern, 2).alias('timestamp'),
    regexp_extract('value', log_pattern, 3).alias('request'),
    regexp_extract('value', log_pattern, 4).cast("integer").alias('status'),
    regexp_extract('value', log_pattern, 5).alias('content_size')
)

# Drop rows missing IP or request info
clean_df = logs_df.filter(logs_df.ip != "")

print(f"Cleaned records: {clean_df.count():,}")

# Save cleaned logs directly to the target (supports HDFS paths)
clean_df.write.mode("overwrite").parquet(args.output)

print(f"Cleaned logs saved to {args.output}")
print("Done cleaning!")

# Stop Spark at the end
spark.stop()
