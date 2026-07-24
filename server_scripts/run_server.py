import os
import subprocess
import sys
import signal
import time


def main():
    server_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
    env = os.environ.copy()
    mode = os.getenv("ARES_PROTECTION_ENABLED", "1")
    env["ARES_PROTECTION_ENABLED"] = mode
    print(f"Starting server with protection enabled={mode}")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"],
        cwd=server_dir,
        env=env,
        stdin=None,
        stdout=None,
        stderr=None,
        text=True,
    )
    try:
        time.sleep(2)
        print("Server process started")
        print("Use Ctrl+C to stop")
        proc.wait()
    except KeyboardInterrupt:
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)


if __name__ == "__main__":
    main()
