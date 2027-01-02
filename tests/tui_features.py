#!/usr/bin/env python3
"""Drives the full-screen UI in a pty for the harness features: the approval
popup's diff and "always" rule, kernel commands in the / menu, the @ file
picker, an image attached by pasting its path, and the status (OSC 7501) and
resume (OSC 7577) reports the terminal receives."""
import base64, codecs, fcntl, hashlib, os, pty, re, select, struct, subprocess, sys, termios, time, unicodedata

W, H = 110, 40
oi, png = sys.argv[1], sys.argv[2]
TOKEN = "test-token-0123456789abcdef"
os.environ["OSC7577_TOKEN"] = TOKEN
pid, fd = pty.fork()
if pid == 0:
    os.execv(oi, [oi])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", H, W, 0, 0))
cells = [[" "] * W for _ in range(H)]
cx = cy = 0; pend = ""; dec = codecs.getincrementaldecoder("utf-8")("replace")
raw = bytearray()

def feed(data):
    global cx, cy, pend, cells
    raw.extend(data)
    t = pend + dec.decode(data); pend = ""; i = 0
    while i < len(t):
        ch = t[i]
        if t.startswith("\x1b]", i):
            j = t.find("\x07", i)
            if j < 0: pend = t[i:]; return
            i = j + 1; continue
        if ch == "\x1b":
            m = re.compile(r"\x1b\[([0-9;?<]*)([@-~])").match(t, i)
            if not m:
                if len(t) - i < 32: pend = t[i:]; return
                i += 1; continue
            ps, f = m.group(1), m.group(2); i = m.end()
            if f == "H":
                r, _, c = ps.partition(";"); cy, cx = int(r or 1) - 1, int(c or 1) - 1
            elif f == "J" and ps == "2":
                cells = [[" "] * W for _ in range(H)]
            continue
        i += 1
        if ch in "\r\n" or ord(ch) < 32: continue
        if 0 <= cy < H and 0 <= cx < W: cells[cy][cx] = ch
        cx += 2 if unicodedata.east_asian_width(ch) in "WF" else 1

def screen(): return "\n".join("".join(r) for r in cells)

def until(s, t=10):
    end = time.time() + t
    while s not in screen() and time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try: feed(os.read(fd, 65536))
            except OSError: break
    if s not in screen():
        print("missing:", s); print(screen()); sys.exit(1)

def keys(*ks):
    for k in ks:
        os.write(fd, k); time.sleep(0.15)

until("type / for commands")
# kernel commands join the menu
keys(b"/gre")
until("/greet")
print("menu-has-custom-command")
keys(b"\x1b", b"\x15")  # close, clear
# the @ picker completes a workspace file
keys(b"@note")
until("notes.txt")
keys(b"\t")
until("@notes.txt")
print("mention-completed")
# a pasted image path becomes an attachment
os.write(fd, b"\x1b[200~" + png.encode() + b"\x1b[201~"); time.sleep(0.2)
until("[image #1]")
print("image-attached")
keys(b"please edit", b"\r")
# the approval shows the diff and the rule "always" saves
until("Allow edit?", 15)
until("+new line")
until("Always allow edit(*)")
print("approval-diff")
keys(b"2")
until("always allowing edit(*)", 10)
until("Edited", 15)
until("done", 15)
print("approved-always")
keys(b"\x04")
while True:  # the reports sent on the way out
    try: data = os.read(fd, 65536)
    except OSError: break
    if not data: break
    feed(data)
_, status = os.waitpid(pid, 0)
print("exit", os.waitstatus_to_exitcode(status))

def b64(v): return base64.b64decode(v + "=" * (-len(v) % 4)).decode()
def fields(body): return dict(p.split("=", 1) for p in body.split(":"))
osc = [(m.group(1).decode(), m.group(2).decode()) for m in re.finditer(rb"\x1b\](7501|7577);([^\x07]*)\x07", raw)]
status = [fields(b) for n, b in osc if n == "7501"]
root = [f for f in status if "id" not in f]
states = [f["state"] + ("/" + f["kind"] if "kind" in f else "") for f in root]
assert all(f.get("app") == "oi" for f in status), status
assert "working" in states and "blocked/permission" in states and "done" in states, states
assert states.index("working") < states.index("blocked/permission") < states.index("done"), states
assert any(b64(f.get("msg", "")) == "Allow edit?" for f in root), root
assert states[-1] == "idle", states
print("status-reported")
resumes = [b for n, b in osc if n == "7577"]
for b in resumes:  # every report is sealed with the token
    body, _, mac = b.rpartition(":mac=")
    assert mac == hashlib.sha256((body + ":" + TOKEN).encode()).hexdigest(), b
cmds = [[b64(x) for x in fields(b)["argv"].split(",")] for b in resumes if "argv=" in b]
assert cmds and os.path.isabs(cmds[0][0]) and "-s" not in cmds[0], cmds
assert cmds[-1][-2] == "-s" and cmds[-1][-1].startswith("s_"), cmds
assert b64(fields(resumes[-2])["cwd"]) == os.getcwd(), resumes
assert "clear=1" in resumes[-1], resumes
print("resume-reported")

sid = cmds[-1][-1]
hint = re.search(rb"resume with: oi -s ([0-9a-f]+)", raw)
assert hint and hint[1].decode() == sid[-8:], raw[-200:]
resumed = subprocess.run([oi, "-s", hint[1].decode()], input="/exit\n", text=True, capture_output=True, timeout=10)
assert resumed.returncode == 0 and "resumed " + sid in resumed.stderr, resumed.stderr
print("resume-hint-ok")
