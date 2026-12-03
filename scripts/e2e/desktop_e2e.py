# The desktop app against a real CLI peer over real TCP, on a virtual display.
# The app listens; the CLI connects, talks, and offers a file. A fake mouse and
# keyboard (X11 XTEST) click Accept and type a reply, exactly like a person.
# Needs: Xvfb, python-xlib, Pillow, and both binaries built.
import os, subprocess, time, tempfile, re, hashlib, threading
from PIL import Image
from Xlib import X, display, XK
from Xlib.ext import xtest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
CLI = os.environ.get("SYMBOLON_BIN") or os.path.join(ROOT, "target", "release", "symbolon")
GUI = os.environ.get("SYMBOLON_GUI") or os.path.join(ROOT, "apps", "desktop", "target", "debug", "symbolon-desktop")
tmp = tempfile.mkdtemp(prefix="sym-desktop-"); env = dict(os.environ, P2P_PASSPHRASE="pw", P2P_LINGER_MS="0")
ok = True
def check(c, msg):
    global ok
    print(("PASS " if c else "FAIL ") + msg); ok = ok and c
def run(a): return subprocess.run([CLI] + a, env=env, capture_output=True, text=True, timeout=60)
def ident(n):
    f = f"{tmp}/{n}.id"; run(["keygen", "--id", f]); o = run(["show", "--id", f]).stdout
    return f, re.search(r"public key : (\w+)", o).group(1)

DISP = ":97"
xvfb = subprocess.Popen(["Xvfb", DISP, "-screen", "0", "1100x700x24"], stderr=subprocess.DEVNULL); time.sleep(1.5)
os.environ["DISPLAY"] = DISP
d = display.Display(DISP)
def shot(name):
    p = f"{tmp}/{name}.png"; subprocess.run(["import", "-window", "root", p], check=True); return p
def click(x, y):
    # egui acts on what it saw in a frame, so give it a frame between each step.
    for dx in (-6, -2, 0):
        xtest.fake_input(d, X.MotionNotify, x=int(x) + dx, y=int(y)); d.sync(); time.sleep(0.25)
    xtest.fake_input(d, X.ButtonPress, 1); d.sync(); time.sleep(0.3)
    xtest.fake_input(d, X.ButtonRelease, 1); d.sync(); time.sleep(0.5)
def typ(text):
    for ch in text:
        sym = XK.string_to_keysym({" ": "space"}.get(ch, ch)); code = d.keysym_to_keycode(sym)
        xtest.fake_input(d, X.KeyPress, code); xtest.fake_input(d, X.KeyRelease, code); d.sync(); time.sleep(0.04)
def enter():
    code = d.keysym_to_keycode(XK.string_to_keysym("Return"))
    xtest.fake_input(d, X.KeyPress, code); xtest.fake_input(d, X.KeyRelease, code); d.sync()
def focus_app():
    # No window manager here, so nobody gives the window keyboard focus; do it.
    for w in d.screen().root.query_tree().children:
        try:
            if w.get_wm_name() == "Symbolon" or (w.get_wm_class() or ("",))[0:1] == ("symbolon-desktop",):
                w.set_input_focus(X.RevertToParent, X.CurrentTime); d.sync(); return w
        except Exception: pass
    return None
def teal_box(img, x0, y0, x1, y1):
    # The Accept button: rows with a long run of the accent colour. (The file
    # icon is the same colour but only ~22 px wide, so it is skipped.)
    px = img.load(); rows = []
    for y in range(y0, y1):
        xs = [x for x in range(x0, x1) if all(abs(px[x, y][i] - c) < 6 for i, c in enumerate((0x2d, 0xd4, 0xbf)))]
        if len(xs) > 40: rows.append((y, min(xs), max(xs)))
    if not rows: return None
    return (min(r[1] for r in rows), rows[0][0], max(r[2] for r in rows), rows[-1][0])

gf, gk = ident("gui"); cf, ck = ident("cli")
open(f"{tmp}/pw", "w").write("pw")
dl = f"{tmp}/dl"; port = 17501
gui = subprocess.Popen([GUI, "--id", gf, "--pass-file", f"{tmp}/pw", "--listen", f"127.0.0.1:{port}", "--trust", ck, "--name", "Pi", "--download-dir", dl],
                       env=dict(os.environ, LIBGL_ALWAYS_SOFTWARE="1"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
time.sleep(5)
win = focus_app(); print("window:", win)
cli = subprocess.Popen([CLI, "connect", "--id", cf, "--trust", gk, "--addr", f"127.0.0.1:{port}"], env=env,
                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
lines = []
threading.Thread(target=lambda: [lines.append(l.rstrip()) for l in cli.stdout], daemon=True).start()
def saw(n, t=20):
    e = time.time() + t
    while time.time() < e:
        if any(n in l for l in lines): return True
        time.sleep(0.2)
    return False
def say(t): cli.stdin.write(t + "\n"); cli.stdin.flush()

check(saw("secure session with"), "app and CLI complete a handshake")
time.sleep(1)
say("hello from the CLI"); time.sleep(1.5)
img = Image.open(shot("a")).convert("RGB")
check(img.getpixel((150, 93)) != img.getpixel((600, 300)), "window renders")

# A file offer arrives; click Accept like a person.
blob = bytes((i * 31 + 7) % 251 for i in range(900_000)); src = f"{tmp}/pic.bin"; open(src, "wb").write(blob)
say(f"/send {src}"); time.sleep(2.5)
img = Image.open(shot("b")).convert("RGB")
box = teal_box(img, 270, 120, 770, 640)
check(box is not None, "an Accept button is on screen")
if box:
    click((box[0] + box[2]) / 2, (box[1] + box[3]) / 2)
    e = time.time() + 20; got = None
    while time.time() < e:
        got = os.path.join(dl, "pic.bin") if os.path.exists(os.path.join(dl, "pic.bin")) else None
        if got: break
        time.sleep(0.3)
    check(got is not None, "the file is saved after Accept")
    if got:
        time.sleep(0.5)
        check(hashlib.sha256(open(got, "rb").read()).digest() == hashlib.sha256(blob).digest(), "saved file matches byte for byte")
    time.sleep(1); shot("c")

# Type a reply into the composer.
click(450, 670); typ("hi back from the window"); enter()
check(saw("hi back from the window", 10), "text typed in the app reaches the CLI")
shot("d")
print("screens in", tmp)
for p in (cli, gui):
    try: p.terminate()
    except Exception: pass
xvfb.terminate()
raise SystemExit(0 if ok else 1)
