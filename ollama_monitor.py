import time
import httpx
import sys

def monitor():
    print("Ollama VRAM Monitor Active (Press Ctrl+C to stop)")
    print("=" * 60)
    try:
        while True:
            resp = httpx.get("http://localhost:11434/api/ps", timeout=2.0)
            if resp.status_code == 200:
                models = resp.json().get("models", [])
                if not models:
                    sys.stdout.write("\r[Ollama] 💤 Idle - No models loaded in VRAM     ")
                else:
                    for m in models:
                        name = m.get("name")
                        size = m.get("size", 0) / (1024**3)
                        sys.stdout.write(f"\r[Ollama] 🧠 Active Model: {name} ({size:.1f} GB) Processing...     ")
            else:
                sys.stdout.write(f"\r[Ollama] ❌ Unresponsive (HTTP {resp.status_code})          ")
            sys.stdout.flush()
            time.sleep(1)
    except Exception as e:
        print(f"\nStopped tracking: {e}")

if __name__ == "__main__":
    monitor()
