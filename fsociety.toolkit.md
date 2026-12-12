# fsociety toolkit

Educational use only. Run these tools on your own devices and accounts, or with written permission. Requires Python 3.14 or newer. Save everything below as `fsociety.py` and run `python3 fsociety.py`.

```python
#!/usr/bin/env python3
"""fsociety - beginner friendly security learning toolkit (single file, standard library only)."""

import getpass
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request

RED = "\033[91m"
RESET = "\033[0m"

MASK = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⣀⣠⣤⣴⣶⣶⣶⣶⣦⣤⣄⣀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⣠⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⣄⠀⠀⠀⠀⠀
⠀⠀⠀⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⠀⠀⠀
⠀⣤⣶⣿⣿⣿⣟⣉⣀⣀⠈⠙⢿⣿⣿⡿⠋⠁⣀⣀⣉⣻⣿⣿⣿⣶⣤⠀
⢈⣿⠄⠈⣻⣿⣿⣿⣿⣿⣷⣀⣨⣿⣿⣅⣀⣾⣿⣿⣿⣿⣿⣟⠁⠠⣿⡁
⠀⣿⠂⣀⣽⣿⣿⡟⠉⠀⠉⢿⣿⣿⣿⣿⡿⠉⠀⠉⢻⣿⣿⣯⣀⠐⣿⠀
⠀⠙⣿⣿⣿⣿⣿⣷⣶⣶⣶⣾⣿⣿⣿⣿⣷⣶⣶⣶⣾⣿⣿⣿⣿⣿⠋⠀
⠀⠀⢻⣿⣿⣿⠿⣻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣟⠿⣿⣿⣿⡟⠀⠀
⠀⠀⠀⠙⣿⠃⠸⣿⣿⡿⠋⠉⠙⠻⠟⠋⠉⠙⢿⣿⣿⠇⠘⣿⠋⠀⠀⠀
⠀⠀⠀⠀⣿⡄⠀⠈⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠁⠀⢠⣿⠀⠀⠀⠀
⠀⠀⠀⠀⠘⣿⣦⣄⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣠⣴⣿⠃⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠘⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠃⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠈⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠟⠁⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠸⣿⣿⣿⣿⣿⣿⣿⣿⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠉⠛⠛⠛⠛⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
"""

TITLE = "F S O C I E T Y"
DISCLAIMER = (
    "Educational use only. Use these tools on YOUR OWN devices and accounts.\n"
    "Never use them on anyone else without written permission.\n"
    "The author takes no responsibility for misuse."
)

HELP = """
Commands:
  scan <host> [ports]   scan common TCP ports (example: scan 127.0.0.1 22,80,443)
  web <url>             check a site's HTTPS and security headers
  image <file>          read basic info and metadata from an image file
  me <your name>        look for your own name on a few public sites
  pass                  test the strength of a password (stays on your computer)
  help                  show this list
  exit                  quit
"""

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080]


def red(text):
    print(RED + text + RESET)


def banner():
    os.system("")
    red(MASK)
    red(TITLE.center(24))
    print()
    red(DISCLAIMER)
    print(HELP)


def cmd_scan(args):
    if not args:
        print("usage: scan <host> [ports]")
        return
    host = args[0]
    if len(args) > 1:
        try:
            ports = [int(p) for p in args[1].split(",")]
        except ValueError:
            print("ports must be numbers separated by commas")
            return
    else:
        ports = COMMON_PORTS
    print(f"Scanning {host} ...")
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            try:
                is_open = s.connect_ex((host, port)) == 0
            except socket.gaierror:
                print("could not resolve that host")
                return
        if is_open:
            print(f"  port {port}: OPEN")
    print("done.")


def cmd_web(args):
    if not args:
        print("usage: web <url>")
        return
    url = args[0]
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "fsociety-learning-tool"})
        with urllib.request.urlopen(req, timeout=8, context=ssl.create_default_context()) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            print(f"status: {r.status}")
    except ssl.SSLError as e:
        print(f"TLS problem: {e}")
        return
    except (urllib.error.URLError, OSError) as e:
        print(f"could not connect: {e}")
        return
    checks = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ]
    for h in checks:
        print(f"  {h}: {'present' if h in headers else 'MISSING'}")
    if "server" in headers:
        print(f"  server header reveals: {headers['server']}")


def cmd_image(args):
    if not args:
        print("usage: image <file>")
        return
    path = args[0]
    if not os.path.isfile(path):
        print("file not found")
        return
    print(f"size: {os.path.getsize(path)} bytes")
    try:
        from PIL import Image, ExifTags
    except ImportError:
        print("for full metadata run: pip install pillow")
        return
    with Image.open(path) as img:
        print(f"format: {img.format}, dimensions: {img.size}")
        exif = img.getexif()
        if not exif:
            print("no EXIF metadata found")
            return
        for tag_id, value in exif.items():
            print(f"  {ExifTags.TAGS.get(tag_id, tag_id)}: {value}")
        gps = exif.get_ifd(0x8825)
        if gps:
            print("  this photo contains GPS location data!")


SITES = {
    "GitHub": "https://github.com/{}",
    "Reddit": "https://www.reddit.com/user/{}",
    "GitLab": "https://gitlab.com/{}",
    "Medium": "https://medium.com/@{}",
}


def cmd_me(args):
    if not args:
        print("usage: me <your username>")
        return
    name = re.sub(r"[^A-Za-z0-9_.-]", "", args[0])
    print(f"Checking public profiles for: {name}")
    for site, pattern in SITES.items():
        url = pattern.format(name)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "fsociety-learning-tool"})
            with urllib.request.urlopen(req, timeout=6) as r:
                print(f"  {site}: found  {url}")
        except urllib.error.HTTPError as e:
            print(f"  {site}: {'not found' if e.code == 404 else 'error ' + str(e.code)}")
        except (urllib.error.URLError, OSError):
            print(f"  {site}: could not connect")


def cmd_pass(_args):
    pw = getpass.getpass("Password to test (hidden, stays on your computer): ")
    score = 0
    score += len(pw) >= 12
    score += len(pw) >= 16
    score += bool(re.search(r"[a-z]", pw)) and bool(re.search(r"[A-Z]", pw))
    score += bool(re.search(r"\d", pw))
    score += bool(re.search(r"[^A-Za-z0-9]", pw))
    if pw.lower() in {"password", "123456", "qwerty", "letmein", "admin"}:
        score = 0
    levels = ["very weak", "weak", "weak", "okay", "strong", "very strong"]
    print(f"strength: {levels[score]} ({score}/5)")
    print("tip: long passphrases beat short complex passwords.")


COMMANDS = {
    "scan": cmd_scan,
    "web": cmd_web,
    "image": cmd_image,
    "me": cmd_me,
    "pass": cmd_pass,
}


def main():
    banner()
    while True:
        try:
            line = input(RED + "fsociety> " + RESET).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        cmd, *args = line.split()
        if cmd == "exit":
            break
        if cmd == "help":
            print(HELP)
        elif cmd in COMMANDS:
            COMMANDS[cmd](args)
        else:
            print("unknown command, type help")


if __name__ == "__main__":
    sys.exit(main())
```
