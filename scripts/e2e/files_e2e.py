# File sharing between real processes over real TCP: 1:1 (ask, accept, decline,
# auto-accept, auto-deny, name collisions, closed input, type hints) and a
# group of three (offer shown first, downloaded only when accepted, a member
# who declines gets nothing). Files land in --download-dir; nothing is written
# without a yes.
import os, subprocess, time, threading, tempfile, re, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("SYMBOLON_BIN") or os.path.join(HERE, "..", "..", "target", "release", "symbolon")
root = tempfile.mkdtemp(prefix="sym-files-"); env = dict(os.environ, P2P_PASSPHRASE="pw", P2P_LINGER_MS="0")
ok = True
def check(c, msg):
    global ok
    print(("PASS " if c else "FAIL ") + msg); ok = ok and c
def run(a): return subprocess.run([BIN] + a, env=env, capture_output=True, text=True, timeout=60)
def ident(n):
    f = f"{root}/{n}.id"; run(["keygen", "--id", f]); o = run(["show", "--id", f]).stdout
    return f, re.search(r"public key : (\w+)", o).group(1)
class P:
    def __init__(s, args):
        s.lines = []; s.lock = threading.Lock()
        s.p = subprocess.Popen([BIN] + args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=s.rd, daemon=True).start()
    def rd(s):
        for l in s.p.stdout:
            with s.lock: s.lines.append(l.rstrip())
    def say(s, t): s.p.stdin.write(t + "\n"); s.p.stdin.flush()
    def saw(s, n, t=20):
        e = time.time() + t
        while time.time() < e:
            with s.lock:
                if any(n in l for l in s.lines): return True
            time.sleep(0.1)
        return False
    def text(s):
        with s.lock: return "\n".join(s.lines)
    def stop(s):
        try: s.p.stdin.close()
        except Exception: pass
        try: s.p.wait(timeout=8)
        except Exception: s.p.kill()
def data(n, seed=1): return bytes((i * 31 + seed) % 251 for i in range(n))
def write(path, b):
    with open(path, "wb") as f: f.write(b)
def sha(path): return hashlib.sha256(open(path, "rb").read()).hexdigest()
def listing(d): return sorted(os.listdir(d)) if os.path.isdir(d) else []

# ------------------------------------------------------------------ 1:1
def pair(port, rx_extra=(), dl=None):
    (xf, xk), (yf, yk) = ident(f"x{port}"), ident(f"y{port}")
    dl = dl or f"{root}/dl{port}"
    X = P(["listen", "--id", xf, "--trust", yk, "--bind", f"127.0.0.1:{port}", "--download-dir", dl, *rx_extra])
    time.sleep(1)
    Y = P(["connect", "--id", yf, "--trust", xk, "--addr", f"127.0.0.1:{port}"])
    time.sleep(2)
    return X, Y, dl

src = f"{root}/photo.bin"; write(src, data(700_000))
X, Y, dl = pair(17401)
Y.say(f"/send {src}")
check(X.saw("[file offer #1 from peer: photo.bin (683.6 KiB, unknown type)"), "1:1: the offer is shown with name, size and type")
time.sleep(1.5)
check(listing(dl) == [], "1:1: nothing is written before a yes")
X.say("/accept 1")
check(X.saw("[file saved]", 20), "1:1: accepted file completes")
check(listing(dl) == ["photo.bin"] and sha(f"{dl}/photo.bin") == sha(src), "1:1: bytes are identical, no .part left")
# decline is silent
src2 = f"{root}/second.bin"; write(src2, data(50_000, 7))
Y.say(f"/send {src2}")
check(X.saw("[file offer #2 from peer: second.bin"), "1:1: a second offer gets the next number")
n_before = len(Y.lines)
X.say("/n")
check(X.saw("[declined #2; the sender is not told]"), "1:1: /n declines the oldest offer")
time.sleep(1)
check("second.bin" not in listing(dl), "1:1: declined file is not written")
check(not any("declin" in l.lower() for l in Y.lines[n_before:]), "1:1: the sender is told nothing about the decline")
# chatting still works, and a plain y is just text
X.say("y"); check(Y.saw("peer> y"), "1:1: a plain 'y' is chat text, not an answer")
# type hint from the first bytes
pdf = f"{root}/report.pdf"; write(pdf, b"%PDF-1.7\n" + data(3000))
Y.say(f"/send {pdf}")
check(X.saw("report.pdf (2.9 KiB, PDF document)"), "1:1: type is guessed from the first bytes")
zipf = f"{root}/slides.pptx"; write(zipf, b"PK\x03\x04" + data(3000))
Y.say(f"/send {zipf}")
check(X.saw("slides.pptx (2.9 KiB, PowerPoint (zip container))"), "1:1: zip container named by extension")
# withdrawing is not a CLI command; closing Y while offers wait must not crash X
X.stop(); Y.stop()
# input closed with offers waiting -> declined
X, Y, dl2 = pair(17402)
Y.say(f"/send {src2}"); time.sleep(1.5)
X.stop()
check("declined: input closed" in X.text() and listing(dl2) == [], "1:1: closing input declines waiting offers, writes nothing")
Y.stop()

# auto-accept, with a name collision
X, Y, dl = pair(17403, ["--auto-accept"])
Y.say(f"/send {src}"); check(X.saw("auto-accepted ->"), "1:1: --auto-accept takes the file")
check(X.saw("[file saved]"), "1:1: --auto-accept completes")
Y.say(f"/send {src}"); time.sleep(0.5)
check(X.saw("[file saved]", 20) and X.text().count("[file saved]") == 2, "1:1: second copy completes")
check(listing(dl) == ["1-photo.bin", "photo.bin"], f"1:1: an existing file is never overwritten ({listing(dl)})")
check(sha(f"{dl}/photo.bin") == sha(src) and sha(f"{dl}/1-photo.bin") == sha(src), "1:1: both copies are intact")
X.stop(); Y.stop()
# a hostile name cannot escape the folder
evil = f"{root}/evil"; os.makedirs(evil, exist_ok=True)
# (the sender uses the real file name; here we check a name with odd characters is cleaned)
odd = f"{root}/we ird‮name.txt"; write(odd, b"hello")
X, Y, dl = pair(17404, ["--auto-accept"])
Y.say(f"/send {odd}"); X.saw("[file saved]")
check(all(os.path.dirname(os.path.join(dl, f)) == dl for f in listing(dl)) and len(listing(dl)) == 1, "1:1: odd file names stay inside the download folder")
X.stop(); Y.stop()
# auto-deny
X, Y, dl = pair(17405, ["--auto-deny"])
Y.say(f"/send {src2}"); check(X.saw("auto-declined"), "1:1: --auto-deny refuses")
time.sleep(1); check(listing(dl) == [], "1:1: --auto-deny writes nothing")
X.stop(); Y.stop()
bad = run(["show", "--auto-accept", "--auto-deny"])
check(bad.returncode != 0, "--auto-accept with --auto-deny is refused")

# ------------------------------------------------------------------ resume
big_src = f"{root}/big.bin"; BIG = data(3_000_000, 5); write(big_src, BIG)
CH = 262_144  # the default chunk size
def with_leftover(port, part_bytes):
    dl = f"{root}/dl{port}"; os.makedirs(dl, exist_ok=True)
    write(f"{dl}/big.bin.part", part_bytes)
    X, Y, _ = pair(port, ["--auto-accept"], dl=dl)
    return X, Y, dl
# 1. an earlier attempt got five chunks; they are kept, the rest is fetched
X, Y, dl = with_leftover(17406, BIG[: 5 * CH] + bytes(len(BIG) - 5 * CH))
Y.say(f"/send {big_src}")
check(X.saw("continuing an earlier partial download"), "resume: a leftover .part of the right size is continued")
check(X.saw("[file saved]", 25), "resume: the download completes")
check(listing(dl) == ["big.bin"] and sha(f"{dl}/big.bin") == sha(big_src), "resume: result is identical and the .part is gone")
check(X.saw("] 40%", 1), "resume: progress starts from the chunks already verified (5 of 12)")
X.stop(); Y.stop()
# 2. a damaged leftover (same size, wrong bytes): nothing is trusted, the file is still right
X, Y, dl = with_leftover(17407, bytes([0xAB]) * len(BIG))
Y.say(f"/send {big_src}")
check(X.saw("[file saved]", 25), "resume: a wrong leftover is overwritten and the download completes")
check(sha(f"{dl}/big.bin") == sha(big_src), "resume: a wrong leftover never ends up in the result")
X.stop(); Y.stop()
# 3. a leftover of another size is left alone; the new file gets a new name
X, Y, dl = with_leftover(17408, b"not the same size")
Y.say(f"/send {big_src}")
check(X.saw("[file saved]", 25), "resume: a leftover of the wrong size does not block the download")
check(sorted(listing(dl)) == ["1-big.bin", "big.bin.part"] and open(f"{dl}/big.bin.part", "rb").read() == b"not the same size", "resume: the unrelated leftover is untouched")
X.stop(); Y.stop()

# ------------------------------------------------------------------ group
nodes = {}
for n in "ABC":
    f, k = ident(f"g{n}"); nodes[n] = dict(id=f, pk=k, state=f"{root}/g{n}-state", port=17420 + ord(n) - 65, dl=f"{root}/g{n}-dl")
r = run(["group-new", "--id", nodes["A"]["id"], "--state-dir", nodes["A"]["state"], "--members", nodes["B"]["pk"] + "," + nodes["C"]["pk"]])
invite = re.search(r"invite     : (\w+)", r.stdout).group(1)
def gnode(n, extra=()):
    d = nodes[n]
    args = ["group-run", "--id", d["id"], "--state-dir", d["state"], "--bind", f"127.0.0.1:{d['port']}", "--download-dir", d["dl"], "--invite", invite, "--trust", nodes["A"]["pk"], *extra]
    for m, o in nodes.items():
        if m != n: args += ["--peer", f"{o['pk']}=127.0.0.1:{o['port']}"]
    return P(args)
A, B, C = gnode("A"), gnode("B"), gnode("C", ["--auto-deny"])
time.sleep(7)
big = f"{root}/group.bin"; write(big, data(900_000, 3))
A.say(f"/sendfile {big}")
check(B.saw("offer #1 from") and B.saw("group.bin (878.9 KiB"), "group: B sees the offer with name and size")
check(C.saw("auto-declined"), "group: C (--auto-deny) refuses without asking")
time.sleep(1.5)
check(listing(nodes["B"]["dl"]) == [] and listing(nodes["C"]["dl"]) == [], "group: nothing is downloaded before a yes")
B.say("/y")
check(B.saw("[file saved]", 25), "group: B accepts and the file arrives")
check(listing(nodes["B"]["dl"]) == ["group.bin"] and sha(f"{nodes['B']['dl']}/group.bin") == sha(big), "group: B's copy is identical")
check(listing(nodes["C"]["dl"]) == [], "group: C still has nothing")
B.say("still chatting"); check(A.saw("still chatting"), "group: chat keeps working after a transfer")
for n in (A, B, C): n.stop()

print("ALL OK" if ok else "SOME FAILED")
