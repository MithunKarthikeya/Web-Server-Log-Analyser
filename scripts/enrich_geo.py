from pyspark.sql import SparkSession
from pyspark.sql.functions import col
from pyspark.sql.types import StructType, StructField, StringType
import argparse
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--input", default="output/clean_logs", help="Input parquet dir with cleaned logs")
parser.add_argument("--output", default="output/clean_logs_geo", help="Output parquet dir with country column")
parser.add_argument("--geolite", required=True, help="Path to GeoLite2-Country.mmdb")
parser.add_argument("--driver-memory", default="4g")
parser.add_argument("--partitions", type=int, default=100, help="Repartition for distinct IP processing")
args = parser.parse_args()

spark = (
    SparkSession.builder
    .appName("Enrich Logs with Geo Country")
    .config("spark.driver.memory", args.driver_memory)
    .getOrCreate()
)

print("✅ Spark started for Geo enrichment")
print(f"📂 Reading: {args.input}")

df = spark.read.parquet(args.input)

# Validate GeoLite database path early to avoid silent task failures
if not os.path.isfile(args.geolite):
    print(f"❌ GeoLite database not found: {args.geolite}")
    print("Please provide a valid path to GeoLite2-Country.mmdb")
    spark.stop()
    sys.exit(1)

# Resolve country for distinct IPs only
distinct_ips = df.select("ip").where(col("ip").isNotNull() & (col("ip") != "")).distinct()
distinct_ips = distinct_ips.repartition(args.partitions)

schema = StructType([
    StructField("ip", StringType(), True),
    StructField("country", StringType(), True),
])

def map_partitions_lookup(iter_rows):
    # One reader per partition (efficient, avoids per-row open)
    reader = None
    try:
        import geoip2.database
        reader = geoip2.database.Reader(args.geolite)
        for row in iter_rows:
            ip = row[0]
            country = "Unknown"
            try:
                resp = reader.country(ip)
                country = resp.country.iso_code or "Unknown"
            except Exception:
                country = "Unknown"
            yield (ip, country)
    except Exception:
        # If the reader cannot open in this executor, do not fail the partition; emit Unknown
        for row in iter_rows:
            ip = row[0]
            yield (ip, "Unknown")
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass

ip_country_df = spark.createDataFrame(distinct_ips.rdd.mapPartitions(map_partitions_lookup), schema=schema)

print("🔁 Joining country back to full dataset...")
df_geo = df.join(ip_country_df, on="ip", how="left")

print("💾 Writing enriched logs with country column...")
df_geo.write.mode("overwrite").parquet(args.output)

print(f"✅ Done: {args.output}")
spark.stop()
