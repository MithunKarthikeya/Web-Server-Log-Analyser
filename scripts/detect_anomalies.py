import argparse
import math
import os
import re
import statistics
import sys
from ipaddress import ip_address, IPv4Address, IPv6Address

from pyspark.sql import SparkSession
from pyspark.sql.functions import (
    col,
    when,
    regexp_extract,
    regexp_replace,
    to_timestamp,
    date_format,
    length,
    lower,
    lit,
    count as _count,
    sum as _sum,
    avg as _avg,
    abs as _abs,
    stddev_pop as _stddev,
    instr,
    split,
    substring,
    substring_index,
    locate,
    expr,
    coalesce,
    size,
    element_at,
)
from pyspark.sql.types import StringType, IntegerType, DoubleType, BooleanType


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="output/clean_logs")
    parser.add_argument("--outdir", default="output")
    parser.add_argument("--driver-memory", default="4g")
    parser.add_argument(
        "--zscore", type=float, default=3.0, help="Z-score threshold for frequency anomalies"
    )
    parser.add_argument(
        "--mad_mult", type=float, default=3.5, help="MAD multiplier for robust anomalies"
    )
    return parser.parse_args()


# No Python UDFs: implement everything via Spark SQL functions to avoid Python worker issues on Windows.


def main():
    args = parse_args()

    # Ensure Spark uses this Python on both driver and executors (fixes python3 not found on Windows)
    os.environ["PYSPARK_PYTHON"] = sys.executable
    os.environ["PYSPARK_DRIVER_PYTHON"] = sys.executable
    # Avoid pulling in external Spark via SPARK_HOME (can mismatch wheel)
    os.environ.pop("SPARK_HOME", None)

    spark = (
        SparkSession.builder.appName("Detect Fake URLs/IPs")
        .config("spark.driver.memory", args.driver_memory)
        .config("spark.pyspark.python", sys.executable)
        .config("spark.pyspark.driver.python", sys.executable)
        .config("spark.executorEnv.PYSPARK_PYTHON", sys.executable)
        .getOrCreate()
    )

    print("Spark session started for anomaly detection")

    df = spark.read.parquet(args.input)

    # Ensure endpoint column exists
    df = df.withColumn(
        "endpoint", regexp_extract(col("request"), r"^\w+\s+([^\s]+)\s+HTTP", 1)
    )

    # Parse timestamp and hour for behavioral features
    df = df.withColumn("ts", to_timestamp(col("timestamp"), "dd/MMM/yyyy:HH:mm:ss Z"))
    df = df.withColumn("hour_bucket", date_format(col("ts"), "yyyy-MM-dd HH:00"))

    # ================= IP-BASED FEATURES =================
    ip_stats = (
        df.groupBy("ip")
        .agg(
            _count(lit(1)).alias("req_count"),
            _sum(when(col("status") >= 400, 1).otherwise(0)).alias("err_count"),
            _avg(when(col("status") >= 400, 1).otherwise(0)).alias("err_rate"),
        )
    )

    # IP validity and private/reserved via regex (IPv4 focus)
    ip_feat = (
        ip_stats
        .withColumn(
            "is_valid",
            (col("ip").rlike(r"^(?:\d{1,3}\.){3}\d{1,3}$")) | (col("ip").rlike(r"^[0-9A-Fa-f:]+$"))
        )
        .withColumn(
            "is_private_or_reserved",
            col("ip").rlike(r"^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)")
            | col("ip").rlike(r"^(22[4-9]|23[0-9])\.")  # multicast-ish
        )
    )

    # Compute z-score with Spark aggregates
    ip_stats_row = ip_feat.agg(_avg("req_count").alias("mu"), _stddev("req_count").alias("sigma")).collect()[0]
    mu_ip = float(ip_stats_row["mu"]) if ip_stats_row["mu"] is not None else 0.0
    sigma_ip = float(ip_stats_row["sigma"]) if ip_stats_row["sigma"] is not None else 0.0

    ip_scored = (
        ip_feat
        .withColumn("z_req_count", when(lit(sigma_ip) == 0.0, lit(0.0)).otherwise((col("req_count") - lit(mu_ip)) / lit(sigma_ip)))
        .withColumn("freq_anomaly", col("z_req_count") >= lit(args.zscore))
        .withColumn("invalid_ip", ~col("is_valid"))
        .withColumn("suspicious_ip_flag", col("invalid_ip") | (~col("is_private_or_reserved") & col("freq_anomaly")))
    )

    # ================= URL/ENDPOINT FEATURES =================
    url_base = df.filter(col("endpoint") != "")

    url_stats = (
        url_base.groupBy("endpoint")
        .agg(
            _count(lit(1)).alias("req_count"),
            _sum(when(col("status") >= 400, 1).otherwise(0)).alias("err_count"),
            _avg(when(col("status") >= 400, 1).otherwise(0)).alias("err_rate"),
        )
    )

    # Derive string features using native Spark functions
    letters_len = length(regexp_replace(col("endpoint"), r"[^A-Za-z]", ""))
    uppers_len = length(regexp_replace(col("endpoint"), r"[^A-Z]", ""))

    url_feat = (
        url_stats
        .withColumn("endpoint_l", lower(col("endpoint")))
        .withColumn("len", length(col("endpoint")))
        # path depth without using regex-in-expr (avoid escaping issues on Windows/Java regex)
        .withColumn("endpoint_path", substring_index(col("endpoint"), "?", 1))
        .withColumn("_parts", split(col("endpoint_path"), "/"))
        .withColumn("path_depth",
                    size(col("_parts"))
                    - when(element_at(col("_parts"), 1) == "", lit(1)).otherwise(lit(0))
                    - when(element_at(col("_parts"), -1) == "", lit(1)).otherwise(lit(0))
        )
        # query length (use substring_index to avoid dynamic position Column in substring)
        .withColumn("query_len",
                    when(
                        instr(col("endpoint"), "?") > 0,
                        length(substring_index(col("endpoint"), "?", -1))
                    ).otherwise(lit(0))
        )
        # suspicious sequences presence
        .withColumn("susp_seq",
            (instr(lower(col("endpoint")), "../") > 0)
            | (instr(lower(col("endpoint")), "%00") > 0)
            | (instr(lower(col("endpoint")), "%2e%2e") > 0)
            | (instr(lower(col("endpoint")), "<script") > 0)
            | (instr(lower(col("endpoint")), " union ") > 0)
            | (instr(lower(col("endpoint")), " select ") > 0)
            | (instr(lower(col("endpoint")), " drop ") > 0)
            | (instr(lower(col("endpoint")), " or 1=1") > 0)
            | (instr(lower(col("endpoint")), "--") > 0)
            | (instr(lower(col("endpoint")), ";--") > 0)
            | (instr(lower(col("endpoint")), "%3cscript") > 0)
            | (instr(lower(col("endpoint")), " onerror=") > 0)
            | (instr(lower(col("endpoint")), " onload=") > 0)
            | (instr(lower(col("endpoint")), "%3ciframe") > 0)
        )
        # uppercase ratio
        .withColumn("upper_ratio", when(letters_len > 0, uppers_len / letters_len).otherwise(lit(0.0)))
        # many digits
        .withColumn("many_digits", (length(regexp_replace(col("endpoint"), r"[^0-9]", "")) >= 8))
    )

    # Frequency anomaly on URLs using z-score
    url_stats_row = url_feat.agg(_avg("req_count").alias("mu"), _stddev("req_count").alias("sigma")).collect()[0]
    mu_u = float(url_stats_row["mu"]) if url_stats_row["mu"] is not None else 0.0
    sigma_u = float(url_stats_row["sigma"]) if url_stats_row["sigma"] is not None else 0.0

    url_scored = (
        url_feat
        .withColumn("z_req_count", when(lit(sigma_u) == 0.0, lit(0.0)).otherwise((col("req_count") - lit(mu_u)) / lit(sigma_u)))
        .withColumn("freq_anomaly", col("z_req_count") >= lit(args.zscore))
        .withColumn("heuristic_score",
                    col("susp_seq").cast("double") * 2.0
                    + (col("query_len") > 150).cast("double") * 1.0
                    + (col("path_depth") > 6).cast("double") * 0.5
                    + (col("upper_ratio") > 0.6).cast("double") * 0.5
                    + col("many_digits").cast("double") * 0.5
                    + (col("err_rate") > 0.5).cast("double") * 1.0
        )
        .withColumn("suspicious_url_flag", (col("heuristic_score") >= lit(1.5)) | col("freq_anomaly"))
    )

    # ================= OUTPUT =================
    # Build HDFS-friendly output paths using forward slashes
    out_base = args.outdir.replace('\\', '/').rstrip('/')

    ip_out = ip_scored.select(
        "ip",
        "req_count",
        "err_rate",
        "is_valid",
        "is_private_or_reserved",
        "z_req_count",
        "freq_anomaly",
        "suspicious_ip_flag",
    )

    url_out = url_scored.select(
        "endpoint",
        "req_count",
        "err_rate",
        "len",
        "path_depth",
        "query_len",
        "susp_seq",
        "upper_ratio",
        "z_req_count",
        "heuristic_score",
        "freq_anomaly",
        "suspicious_url_flag",
    )

    ip_out_path = f"{out_base}/fake_ips"
    url_out_path = f"{out_base}/fake_urls"

    # Write small CSVs (coalesce to 1 to simplify)
    (
        ip_out.coalesce(1)
        .write.mode("overwrite")
        .option("header", True)
        .csv(ip_out_path)
    )

    (
        url_out.coalesce(1)
        .write.mode("overwrite")
        .option("header", True)
        .csv(url_out_path)
    )

    print(f"Saved suspicious IPs to: {ip_out_path}")
    print(f"Saved suspicious URLs to: {url_out_path}")

    spark.stop()
    print("Anomaly detection completed!")


if __name__ == "__main__":
    main()
