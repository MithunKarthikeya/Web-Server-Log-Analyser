import sys
import findspark
findspark.init()

from pyspark.sql import SparkSession


spark = SparkSession.builder \
    .appName("SparkCheck") \
    .master("local[*]") \
    .getOrCreate()

print("✅ Spark running successfully!")
print("Spark version:", spark.version)

spark.stop()
