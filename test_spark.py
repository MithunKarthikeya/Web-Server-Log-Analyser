import findspark
findspark.init()

from pyspark.sql import SparkSession
spark = SparkSession.builder.appName("TestSpark").getOrCreate()

print("✅ Spark running!")
print("Spark version:", spark.version)

spark.stop()
