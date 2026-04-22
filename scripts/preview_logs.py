import os

# Use relative and absolute paths for clarity
relative_path = "data/access_log.txt"
absolute_path = os.path.abspath(relative_path)

print(f"🔍 Checking for file at: {absolute_path}")

if not os.path.exists(relative_path):
    print("❌ File not found at relative path.")
    print("🔁 Trying one directory up...")

    # Try parent directory (in case script runs from 'scripts' folder)
    parent_path = os.path.abspath(os.path.join("..", "data", "access_log.txt"))
    print(f"📂 Checking parent path: {parent_path}")

    if os.path.exists(parent_path):
        print(f"✅ File found at: {parent_path}\n")
        path_to_read = parent_path
    else:
        print("❌ Still not found. Please check file location.")
        exit(1)
else:
    print(f"✅ File found at: {absolute_path}\n")
    path_to_read = relative_path

# Read first few lines
with open(path_to_read, "r", encoding="utf-8", errors="ignore") as f:
    print("📄 Preview of first 5 lines:\n")
    for i in range(5):
        line = f.readline()
        if not line:
            break
        print(line.strip())
