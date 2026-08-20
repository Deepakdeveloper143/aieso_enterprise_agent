import subprocess
import sys

result = subprocess.run(
    [sys.executable, "-m", "pytest", "tests/", "-q", "--tb=no"],
    capture_output=True,
    text=True,
    timeout=600,
)
print("STDOUT:")
print(result.stdout[-5000:] if len(result.stdout) > 5000 else result.stdout)
print("\nSTDERR:")
print(result.stderr[-5000:] if len(result.stderr) > 5000 else result.stderr)
print(f"\nReturn code: {result.returncode}")