#!/usr/bin/python3
# threader4000 - Multi-threaded Port Scanner
# A project by The Mayor, rewritten by helidem
# v1.0.8
# https://github.com/helidem/threader4000
# Licensed under GNU GPLv3 Standards.  https://www.gnu.org/licenses/gpl-3.0.en.html


import socket
import os
import time
import threading
import sys
import shutil
import argparse
import subprocess
from queue import Queue
from datetime import datetime

TOTAL_PORTS = 65535
PORT_RANGE = range(1, TOTAL_PORTS + 1)


def parse_args():
    parser = argparse.ArgumentParser(
        description="threader4000 - Multi-threaded Port Scanner")
    parser.add_argument("target", nargs="?",
                        help="Target IP address or hostname (skips the prompt)")
    parser.add_argument("--timeout", type=float, default=0.30,
                        help="Per-port connection timeout in seconds (default: 0.30)")
    parser.add_argument("--threads", type=int, default=200,
                        help="Number of scanning threads (default: 200)")
    return parser.parse_args()


def banner():
    print("-" * 60)
    print("        Threader 4000 - Multi-threaded Port Scanner          ")
    print("                       Version 1.0.8                    ")
    print("                   A project by The Mayor               ")
    print("                    Rewritten by Helidem               ")
    print("-" * 60)


def resolve_target(preset=None):
    """Prompt (or accept a preset) until a resolvable target is given."""
    while True:
        if preset:
            target = preset.strip()
            preset = None
        else:
            target = input("Enter your target IP address or URL here: ").strip()
        if not target:
            print("[-] Please enter a target.\n")
            continue
        try:
            return target, socket.gethostbyname(target)
        except socket.gaierror:
            print("\n[-] Invalid format. Please use a correct IP or web address.\n")


def scan(target, t_ip, timeout, threads):
    socket.setdefaulttimeout(timeout)
    print_lock = threading.Lock()
    count_lock = threading.Lock()
    discovered_ports = []
    scanned = [0]
    show_progress = sys.stdout.isatty()

    print("-" * 60)
    print("Scanning target " + t_ip)
    print("Time started: " + str(datetime.now()))
    print("-" * 60)
    start = datetime.now()

    def render():
        with count_lock:
            done = scanned[0]
        pct = done * 100 // TOTAL_PORTS
        bar_len = 30
        filled = pct * bar_len // 100
        bar = "#" * filled + "-" * (bar_len - filled)
        with print_lock:
            sys.stdout.write("\r[{}] {:3d}%  {}/{} scanned  {} open".format(
                bar, pct, done, TOTAL_PORTS, len(discovered_ports)))
            sys.stdout.flush()
        return done

    def portscan(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect((t_ip, port))
            with print_lock:
                if show_progress:
                    sys.stdout.write("\r\033[K")  # clear the progress line first
                print("[+] Port {} is open".format(port))
            discovered_ports.append(port)
        except (ConnectionRefusedError, OSError):
            pass
        finally:
            s.close()
        with count_lock:
            scanned[0] += 1

    def threader():
        while True:
            worker = q.get()
            if worker is None:  # sentinel: no more work, shut the thread down
                q.task_done()
                break
            portscan(worker)
            q.task_done()

    def progress_loop():
        while render() < TOTAL_PORTS:
            time.sleep(0.25)

    q = Queue()
    for _ in range(threads):
        threading.Thread(target=threader, daemon=True).start()

    prog = None
    if show_progress:
        prog = threading.Thread(target=progress_loop, daemon=True)
        prog.start()

    for port in PORT_RANGE:
        q.put(port)
    for _ in range(threads):
        q.put(None)
    q.join()

    if prog is not None:
        prog.join()
        render()
        sys.stdout.write("\n")
        sys.stdout.flush()

    elapsed = datetime.now() - start
    ports = sorted(discovered_ports)
    print("-" * 60)
    print("Port scan completed in " + str(elapsed))
    print("{} open port(s) found: {}".format(
        len(ports), ", ".join(str(p) for p in ports) if ports else "none"))
    print("-" * 60)
    return ports


def suggested_nmap(target, ports):
    if not ports:
        return None, None
    portstr = ",".join(str(p) for p in ports)
    args = ["nmap", "-p" + portstr, "-sV", "-sC", "-T4", "-Pn", "-oA", target, target]
    return args, " ".join(args)


def run_nmap(target, args):
    if shutil.which("nmap") is None:
        print("[-] nmap was not found on your PATH. Install it or run the scan manually.")
        return
    cwd = os.getcwd()
    out_dir = target.replace(os.sep, "_")
    try:
        os.makedirs(out_dir, exist_ok=True)
        os.chdir(out_dir)
        print("-" * 60)
        start = datetime.now()
        subprocess.run(args)
        print("-" * 60)
        print("Nmap scan completed in " + str(datetime.now() - start))
    finally:
        os.chdir(cwd)  # restore, so a follow-up scan starts from a known place


def menu(target, ports):
    args, nmap = suggested_nmap(target, ports)
    print("threader4000 recommends the following Nmap scan:")
    print("*" * 60)
    print(nmap if nmap else "No open ports were found - no scan to recommend.")
    print("*" * 60)
    while True:
        print("Would you like to run Nmap or quit to terminal?")
        print("-" * 60)
        print("1 = Run suggested Nmap scan")
        print("2 = Run another threader4000 scan")
        print("3 = Exit to terminal")
        print("-" * 60)
        choice = input("Option Selection: ").strip()
        if choice == "1":
            if not args:
                print("[-] No open ports to scan.\n")
                continue
            run_nmap(target, args)
            print("Press enter to continue...")
            input()
        elif choice == "2":
            return "rescan"
        elif choice == "3":
            return "exit"
        else:
            print("Please make a valid selection\n")


def main():
    opts = parse_args()
    banner()
    preset = opts.target
    while True:
        target, t_ip = resolve_target(preset)
        preset = None
        ports = scan(target, t_ip, opts.timeout, opts.threads)
        if menu(target, ports) == "exit":
            break


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\nGoodbye!")
        sys.exit(0)
