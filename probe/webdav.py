"""Temporary: what a scan does to a WebDAV drive that copyparty serves."""
import os, random, subprocess, sys, threading, time
from pathlib import Path
import folder_facts as ff

data = Path(os.environ["RUNNER_TEMP"]) / "data"
SIZES = {"small.txt": 28, "photo.bin": 100_000, "video.bin": 5_000_000, "big.bin": 60_000_000, "zeros.bin": 100_000}
for sub in ("sizes", "nosniff", "scan"):
    (data / sub).mkdir(parents=True)
    for name, n in SIZES.items():
        body = b"\0" * n if name == "zeros.bin" else (b"some text here " * 9)[:n] if n < 100 else random.Random(n).randbytes(n)
        (data / sub / name).write_bytes(body)

log = []
srv = subprocess.Popen([sys.executable, "-u", "-m", "copyparty", "-p", "3923", "-v", f"{data}::r", "--no-dedup" if False else "-nw"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                       env={**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"})
threading.Thread(target=lambda: [log.append(x.rstrip()) for x in srv.stdout], daemon=True).start()
time.sleep(12)


def phase(title):
    time.sleep(3)
    print("==", title)
    for line in log:
        if any(w in line for w in ("GET", "HEAD", "PROPFIND", "%", "rror")):
            print("    srv:", line[:170])
    log.clear()
    sys.stdout.flush()


print("\n".join("  start: " + x[:150] for x in log[-6:])); log.clear()
if sys.argv[1] == "windows":
    cmds = ("sc.exe config webclient start= demand", "net start webclient", r"net use W: http://127.0.0.1:3923/")
else:
    cmds = ("rclone config create party webdav url=http://127.0.0.1:3923 vendor=owncloud pacer_min_sleep=0.01ms",)
for cmd in cmds:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=90); print(cmd, "->", p.returncode, (p.stdout + p.stderr).strip()[-200:])
if sys.argv[1] != "windows":
    subprocess.Popen("rclone mount --vfs-cache-mode writes --dir-cache-time 5s party: W:")
    for _ in range(30):
        time.sleep(1)
        if os.path.exists("W:/"):
            break
ff.show_cloud_details()
root = Path("W:/")
print(os.listdir(root))
phase("mounted and listed")
for name in SIZES:
    p = root / "sizes" / name
    with os.scandir(root / "sizes") as it:
        e = next(x for x in it if x.name == name)
    st = e.stat(follow_symlinks=False); t = time.time()
    disk = ff.windows_disk_size(str(p), st.st_size)
    print(f"  {name}: size {st.st_size} disk {disk} attr {st.st_file_attributes:#x} absent {ff.is_absent(e, st, disk)} cloud {ff.is_cloud_only(st)} {time.time()-t:.2f}s")
phase("after only asking for the space on disk")
for sub, extra in (("nosniff", ["--no-sniff"]), ("scan", [])):
    t = time.time()
    p = subprocess.run([sys.executable, "probe/folder_facts.py", str(root / sub), "-q", "-o", str(data.parent / sub), *extra], capture_output=True, text=True, timeout=200)
    print(sub, "exit", p.returncode, p.stderr[-300:], f"{time.time()-t:.1f}s")
    text = (data.parent / f"{sub}.md").read_text(encoding="utf-8")
    print(text.split("## Folder structure")[1][:900]); print("\n".join(x for x in text.splitlines() if "rror" in x or "nreadable" in x or "Couldn" in x))
    phase("after scan " + " ".join(extra))
sys.stdout.flush(); os._exit(0)
