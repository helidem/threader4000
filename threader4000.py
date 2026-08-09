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

DEFAULT_TOTAL_PORTS = 65535

NMAP_TOP_1000_PORTS = """1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3007,3011,3013,3017,3030-3031,3052,3071,3077,3128,3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,5959-5963,5987-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389"""


def parse_port_ranges(port_ranges):
    ports = []
    for port_range in port_ranges.split(","):
        port_range = port_range.strip()
        if "-" in port_range:
            start, end = port_range.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(port_range))
    return tuple(ports)


def get_port_range(fast=False):
    if fast:
        return parse_port_ranges(NMAP_TOP_1000_PORTS)
    return range(1, DEFAULT_TOTAL_PORTS + 1)


def parse_args():
    parser = argparse.ArgumentParser(
        description="threader4000 - Multi-threaded Port Scanner")
    parser.add_argument("target", nargs="?",
                        help="Target IP address or hostname (skips the prompt)")
    parser.add_argument("--timeout", type=float, default=0.30,
                        help="Per-port connection timeout in seconds (default: 0.30)")
    parser.add_argument("--threads", type=int, default=200,
                        help="Number of scanning threads (default: 200)")
    parser.add_argument("-F", "--fast", action="store_true",
                        help="Scan Nmap's default top 1000 TCP ports")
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


def scan(target, t_ip, timeout, threads, fast=False):
    socket.setdefaulttimeout(timeout)
    print_lock = threading.Lock()
    count_lock = threading.Lock()
    discovered_ports = []
    scanned = [0]
    show_progress = sys.stdout.isatty()
    port_range = get_port_range(fast)
    total_ports = len(port_range)

    print("-" * 60)
    print("Scanning target " + t_ip)
    print("Time started: " + str(datetime.now()))
    print("-" * 60)
    start = datetime.now()

    def render():
        with count_lock:
            done = scanned[0]
        pct = done * 100 // total_ports
        bar_len = 30
        filled = pct * bar_len // 100
        bar = "#" * filled + "-" * (bar_len - filled)
        with print_lock:
            sys.stdout.write("\r[{}] {:3d}%  {}/{} scanned  {} open".format(
                bar, pct, done, total_ports, len(discovered_ports)))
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
        while render() < total_ports:
            time.sleep(0.25)

    q = Queue()
    for _ in range(threads):
        threading.Thread(target=threader, daemon=True).start()

    prog = None
    if show_progress:
        prog = threading.Thread(target=progress_loop, daemon=True)
        prog.start()

    for port in port_range:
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
        ports = scan(target, t_ip, opts.timeout, opts.threads, opts.fast)
        if menu(target, ports) == "exit":
            break


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\nGoodbye!")
        sys.exit(0)
