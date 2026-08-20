import traceback

try:
    import app.main
    print("IMPORT OK")
except Exception as e:
    print("IMPORT FAILED:")
    traceback.print_exc()
