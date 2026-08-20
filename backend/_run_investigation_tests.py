import subprocess
import sys

result = subprocess.run(
    [sys.executable, "-m", "pytest", "tests/test_investigation_api.py", "-q", "--tb=short"],
    capture_output=True,
    text=True,
    timeout=180,
)
print("STDOUT:")
print(result.stdout[-8000:] if len(result.stdout) > 8000 else result.stdout)
print("\nSTDERR:")
print(result.stderr[-8000:] if len(result.stderr) > 8000 else result.stderr)
print(f"\nReturn code: {result.returncode}")