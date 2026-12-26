"""
PacketPatrol All-in-One Launcher.
Runs both the FastAPI backend and React frontend concurrently in a single terminal.
Press Ctrl+C to cleanly stop both services.
"""

import contextlib
import os
import signal
import subprocess
import sys
import time
import webbrowser
from threading import Thread

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
FRONTEND_DIR = os.path.join(ROOT_DIR, "frontend")

processes = []

def stream_output(process, prefix, color_code):
    reset_code = "\033[0m"
    with contextlib.suppress(Exception):
        for line in iter(process.stdout.readline, ""):
            if not line:
                break
            print(f"{color_code}[{prefix}]{reset_code} {line.rstrip()}", flush=True)

def cleanup(*args):
    print("\n\033[33m[SHUTDOWN] Stopping PacketPatrol services...\033[0m", flush=True)
    for p in processes:
        if p.poll() is None:
            with contextlib.suppress(Exception):
                if sys.platform == "win32":
                    subprocess.call(["taskkill", "/F", "/T", "/PID", str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    p.terminate()
    print("\033[32m[SHUTDOWN] All services stopped successfully.\033[0m", flush=True)
    sys.exit(0)

def main():
    os.system("")

    print("\033[36m============================================================")
    print(" PACKETPATROL - ENTERPRISE DFIR PLATFORM")
    print("============================================================\033[0m", flush=True)
    print("Starting FastAPI Backend (:8000) & React Frontend (:5173)...", flush=True)
    print("Press \033[33mCtrl+C\033[0m at any time to stop both services.\n", flush=True)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    backend_cmd = [sys.executable, "-m", "uvicorn", "app.main:app", "--port", "8000", "--host", "127.0.0.1", "--reload"]
    backend_proc = subprocess.Popen(
        backend_cmd,
        cwd=BACKEND_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    processes.append(backend_proc)
    Thread(target=stream_output, args=(backend_proc, "BACKEND", "\033[36m"), daemon=True).start()

    npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
    frontend_cmd = [npm_cmd, "run", "dev"]
    frontend_proc = subprocess.Popen(
        frontend_cmd,
        cwd=FRONTEND_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    processes.append(frontend_proc)
    Thread(target=stream_output, args=(frontend_proc, "FRONTEND", "\033[32m"), daemon=True).start()

    time.sleep(3)
    print("\n\033[32m[READY] Services running!\033[0m", flush=True)
    print("  * PacketPatrol Landing: \033[4mhttp://127.0.0.1:5173/\033[0m", flush=True)
    print("  * Login Screen:         \033[4mhttp://127.0.0.1:5173/login\033[0m", flush=True)
    print("  * Public Live Demo:     \033[4mhttp://127.0.0.1:5173/demo\033[0m", flush=True)
    print("  * Backend API:          \033[4mhttp://localhost:8000/api/v1\033[0m", flush=True)
    print("  * Interactive Swagger:  \033[4mhttp://localhost:8000/docs\033[0m\n", flush=True)
    with contextlib.suppress(Exception):
        webbrowser.open("http://127.0.0.1:5173/")

    try:
        while True:
            for p in processes:
                if p.poll() is not None:
                    print(f"\n\033[31m[WARNING] A service process (PID {p.pid}) exited with code {p.returncode}\033[0m", flush=True)
                    cleanup()
            time.sleep(1)
    except KeyboardInterrupt:
        cleanup()

if __name__ == "__main__":
    main()
