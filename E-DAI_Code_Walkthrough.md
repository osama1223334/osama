# E-DAI Code Explained — From Zero to Every Line

> A professor-style, line-by-line walkthrough of the four detection-side scripts
>
> **Project:** E-DAI — AI-driven Dynamic ARP Inspection
>
> **Files:** `capture_arp.py` · `extract_features.py` · `train_ai.py` · `smart_engine.py`
>
> **Purpose:** defense preparation — understand and explain every line
>
> **Edition:** post-fix build, all eight E-DAI fixes included · November 2026

## Table of Contents

- [Executive Summary](#executive-summary)
- [1. The Big Picture: What This Code Does and Why](#1-the-big-picture-what-this-code-does-and-why)
  - [1.1 The problem E-DAI solves](#11-the-problem-e-dai-solves)
  - [1.2 The pipeline and the four files](#12-the-pipeline-and-the-four-files)
  - [1.3 The data contract: what one ARP packet becomes](#13-the-data-contract-what-one-arp-packet-becomes)
  - [1.4 Three ideas that unlock every line](#14-three-ideas-that-unlock-every-line)
  - [1.5 The eight fixes at a glance](#15-the-eight-fixes-at-a-glance)
- [2. capture_arp.py, Line by Line](#2-capture_arppy-line-by-line)
  - [2.1 What this script must accomplish](#21-what-this-script-must-accomplish)
  - [2.2 The imports (lines 1-2)](#22-the-imports-lines-1-2)
  - [2.3 Constants and the optional interface (lines 5-7)](#23-constants-and-the-optional-interface-lines-5-7)
  - [2.4 Creating the log file with its header (lines 10-14)](#24-creating-the-log-file-with-its-header-lines-10-14)
  - [2.5 The packet handler (lines 15-21)](#25-the-packet-handler-lines-15-21)
  - [2.6 Starting the sniffer (lines 22-23)](#26-starting-the-sniffer-lines-22-23)
- [3. extract_features.py, Line by Line](#3-extract_featurespy-line-by-line)
  - [3.1 From packets to behaviour numbers](#31-from-packets-to-behaviour-numbers)
  - [3.2 Imports, constants, and a pure function (lines 1-7)](#32-imports-constants-and-a-pure-function-lines-1-7)
  - [3.3 The groupby ledger (lines 9-16)](#33-the-groupby-ledger-lines-9-16)
  - [3.4 Duration and the honest packet rate (lines 18-26)](#34-duration-and-the-honest-packet-rate-lines-18-26)
  - [3.5 reply_ratio and the return (lines 27-29)](#35-reply_ratio-and-the-return-lines-27-29)
  - [3.6 Running it as a script (lines 33-41)](#36-running-it-as-a-script-lines-33-41)
- [4. train_ai.py, Line by Line](#4-train_aipy-line-by-line)
  - [4.1 One-Class SVM in plain words](#41-one-class-svm-in-plain-words)
  - [4.2 The imports (lines 1-9)](#42-the-imports-lines-1-9)
  - [4.3 Loading and filtering: only clean rows may teach (lines 12-34)](#43-loading-and-filtering-only-clean-rows-may-teach-lines-12-34)
  - [4.4 Showing what was removed and kept (lines 36-45)](#44-showing-what-was-removed-and-kept-lines-36-45)
  - [4.5 Real rows plus 300 synthetic ones (lines 48-61)](#45-real-rows-plus-300-synthetic-ones-lines-48-61)
  - [4.6 Scaling: one ruler for every number (lines 64-66)](#46-scaling-one-ruler-for-every-number-lines-64-66)
  - [4.7 Fitting the model and saving the contract (lines 69-76)](#47-fitting-the-model-and-saving-the-contract-lines-69-76)
- [5. smart_engine.py, Line by Line](#5-smart_enginepy-line-by-line)
  - [5.1 The courtroom picture](#51-the-courtroom-picture)
  - [5.2 Imports, paths, and the veto threshold (lines 1-21)](#52-imports-paths-and-the-veto-threshold-lines-1-21)
  - [5.3 Building the trusted baseline (lines 25-35)](#53-building-the-trusted-baseline-lines-25-35)
  - [5.4 Blocking a MAC address safely (lines 39-54)](#54-blocking-a-mac-address-safely-lines-39-54)
  - [5.5 Starting the scan: checks, model, database (lines 58-98)](#55-starting-the-scan-checks-model-database-lines-58-98)
  - [5.6 Printing the baseline (lines 101-104)](#56-printing-the-baseline-lines-101-104)
  - [5.7 Preparing each IP for judgement (lines 107-119)](#57-preparing-each-ip-for-judgement-lines-107-119)
  - [5.8 The decision ladder (lines 122-155)](#58-the-decision-ladder-lines-122-155)
  - [5.9 Verdict and audit row (lines 158-173)](#59-verdict-and-audit-row-lines-158-173)
  - [5.10 Enforcing the bans and closing the case (lines 176-193)](#510-enforcing-the-bans-and-closing-the-case-lines-176-193)
- [6. One Attack, End to End: The 2026-11-30 Run](#6-one-attack-end-to-end-the-2026-11-30-run)
  - [6.1 Before and after](#61-before-and-after)
  - [6.2 The packet's journey](#62-the-packets-journey)
- [7. Defense Crib: Twenty Questions You Must Survive](#7-defense-crib-twenty-questions-you-must-survive)
- [8. Final Checklist Before You Present](#8-final-checklist-before-you-present)

## Executive Summary

This guide teaches you to understand and explain every line of the four detection-side scripts of the E-DAI project (E-DAI — AI-driven Dynamic ARP Inspection): capture_arp.py, extract_features.py, train_ai.py and smart_engine.py. It was written for one purpose: that you can stand at your defense, point at any line, and say what it does, why it exists, and what would happen if you removed it. The method is the same a professor uses in a code review seminar: first the idea behind the file, then the source lines in their exact order, each followed by an explanation, and finally the questions an examiner is most likely to ask.

The system itself is small enough to fully understand, which is its strength. One script listens to the network and writes down every ARP packet it sees. Another turns those raw rows into four behavior numbers per device. A third teaches a One-Class Support Vector Machine (One-Class SVM) what the word normal means for your network. The fourth is the judge: it combines a voting rule called the Dominance Ratio with the AI's verdict, enforces its decisions with iptables, and records everything in an SQLite database. Eight small fixes were applied to the original code during testing; this guide explains the fixed code, and every fix is marked in the source with an E-DAI fix comment so you always know what is original and what was repaired.

Read Chapters 1 and 6 first if your time is short: Chapter 1 gives you the three ideas that unlock every line, and Chapter 6 follows one real attack packet through all four files using the real numbers from the Kali run of 2026-11-30. Chapter 7 then lists the twenty questions you must survive at the defense, with short answers.

## 1. The Big Picture: What This Code Does and Why

### 1.1 The problem E-DAI solves

ARP, the Address Resolution Protocol, is the telephone book of a local network: before a machine can send an IP packet to another machine on the same LAN, it must ask who has this IP address, and the owner answers with its MAC (hardware) address. The protocol was defined in 1982 (RFC 826) for a trusted campus network and has no authentication at all: any machine can answer any question with any address it likes. Two attacks follow directly from this. ARP spoofing means an attacker repeatedly answers on behalf of someone else, for example claiming to be the gateway, which redirects the victim's traffic through the attacker (a man-in-the-middle position) or simply cuts the victim off (denial of service). ARP flooding means firing huge numbers of ARP packets to exhaust the receiving machines or switches.

The classic industry answer is Dynamic ARP Inspection (DAI), a feature on managed switches. DAI checks every ARP packet against the DHCP Snooping Binding Table, a list the switch builds by watching DHCP leases: this IP was leased to this MAC, so this claim is legitimate. The weakness of DAI is in its foundation: on any network without DHCP — servers with static addresses, lab networks, embedded devices — the binding table never exists, and classic DAI has nothing to check against. E-DAI's contribution is exactly here: it replaces the externally maintained table with a self-maintained Smart Binding Table that the machine itself builds by learning what normal ARP behavior looks like on its own network, using an unsupervised AI model. That is why the project matters and it is the first sentence of your defense.

### 1.2 The pipeline and the four files

The four scripts form a conveyor belt: each one consumes the output of the previous one and produces the input of the next. Nothing is hidden between them — the handovers happen through ordinary files on disk, which is why you can inspect every intermediate result by opening the files.

**Table 1: The four files, their roles, inputs and outputs**

| **File** | **Role in one sentence** | **Input** | **Output** |
|---|---|---|---|
| capture_arp.py | Listens on the network and logs every ARP packet as one CSV row | live network traffic (needs sudo) | data/arp_log.csv |
| extract_features.py | Aggregates the raw rows into four behavior numbers per IP address | data/arp_log.csv | data/features.csv |
| train_ai.py | Filters clean rows, augments them, fits the One-Class SVM, saves it | data/arp_log.csv | ai/model.pkl |
| smart_engine.py | Votes, asks the AI, decides, blocks attackers, writes the audit trail | data/arp_log.csv + ai/model.pkl | screen verdicts + iptables rules + smart_table.db |

Notice the deliberate asymmetry: training happens once, detection happens every scan. You capture normal traffic for about a minute, train, and from that moment the engine can be run at any time against the live capture file, including a capture that already contains an attack. The model file ai/model.pkl is the frozen memory of what normal looked like when you trained.

### 1.3 The data contract: what one ARP packet becomes

Every understanding of the later code depends on one thing: the exact shape of a row in data/arp_log.csv. When capture_arp.py sees an ARP packet, it writes six fields. The two most important are named after the ARP header itself: psrc is the sender protocol address — the IP the packet claims to speak for — and hwsrc is the sender hardware address — the MAC that makes the claim. In a forged reply, these two fields are precisely the lie: the attacker fills in someone else's IP with its own fake MAC. Everything E-DAI does downstream is checking whether such claims are consistent with what the network usually says.

**Table 2: One CSV row = one ARP packet (the six columns)**

| **Column** | **ARP header field** | **Meaning** | **Example** |
|---|---|---|---|
| timestamp | — | Capture time: seconds since 1 Jan 1970 (a float) | 1796000055.0 |
| op | opcode | 1 = request (who-has), 2 = reply (is-at) | 2 |
| src_ip | psrc | The IP the sender claims to have | 192.168.75.2 |
| src_mac | hwsrc | The MAC claiming that IP | 00:11:22:33:44:55 |
| dst_ip | pdst | The target IP of the question/answer | 192.168.75.134 |
| dst_mac | hwdst | The target MAC (or broadcast ff:ff:...:ff) | 00:0c:29:aa:bb:01 |

### 1.4 Three ideas that unlock every line

**First: the groupby ledger.** Almost every clever line in this project is a variation of one move — group the rows by the claimed IP, then compute a small statistic per group. A groupby turns a pile of packets into one ledger page per IP address: how many packets, how many different MACs, when first and last seen, what share were replies. Once you see groupby as the ledger keeper, extract_features.py and the baseline builder in smart_engine.py become almost obvious.

**Second: the fence around normal.** A normal classifier needs examples of good and bad behavior. Here we only have examples of good (a clean capture), so the project uses a one-class method: the One-Class SVM draws the tightest fence it can around the normal points in feature space and calls anything outside the fence an outlier. The learned fence lives in ai/model.pkl. This is why the project needs no recorded attacks to train — the fence is built from normal life alone.

**Third: the signed margin.** The model does not only answer normal/abnormal; its decision_function returns a signed number: positive means comfortably inside the fence, negative means outside, and the more negative it is, the stranger the behavior. Real hosts in the project's captures scored between -0.022 and +0.155, while the forged spoof scored -1.255 and -2.539 in the two real runs. That single signed number is what allows the engine's AI veto: trust granted by a voting rule can be overturned when the margin says this is no ordinary device.

With those three ideas in place, the whole architecture can be said in one sentence: capture claims, reduce each IP to four numbers, fence the normal region, and let a majority vote propose trust that a strongly negative AI margin can still veto before anything is blocked.

### 1.5 The eight fixes at a glance

The code you are studying is the original project plus eight minimal fixes, each marked in the source with an E-DAI fix comment and each justified by an observed failure in testing (the full changelog with evidence is in FIXES.md next to the code). You must be able to name them, because they show engineering judgment — examiners reward students who found and repaired weaknesses in their own system far more than students who claim perfection.

**Table 3: The eight E-DAI fixes and the failures behind them**

| **#** | **File** | **Fix in one line** | **Failure that motivated it** |
|---|---|---|---|
| 1 | capture_arp.py | Create the data/ folder before writing the log | Fresh clone crashed: data/ did not exist |
| 2 | train_ai.py | Create the ai/ folder before saving model.pkl | joblib.dump crashed without the folder |
| 3 | train_ai.py | Widen the synthetic rate range to 0.001-0.5 pps | Every real host scored as an anomaly |
| 4 | smart_engine.py | Pick the least-seen MAC as the offender; tolerate missing sudo | The real gateway MAC was blocked instead of the attacker |
| 5 | smart_engine.py | AI veto: score below -1.0 overrides a trusted baseline | A silent gateway let the attacker win the vote; the run said clean |
| 6 | extract_features.py | Rate single-packet hosts over the capture window | One quiet packet looked like a 1.0 pps burst |
| 7 | train_ai.py | Never train on an IP claimed by more than one MAC | A stale attack capture would teach spoofing as normal |
| 8 | train_ai.py | Never train on IPs faster than the 0.5 pps ceiling; print removed IPs | The 10-packet spoof (mac_count = 1) sat inside the training data |

## 2. capture_arp.py, Line by Line

### 2.1 What this script must accomplish

This is the sensory organ of the system, and its job description has four clauses. It must watch one network interface and react only to ARP packets. It must convert every ARP packet into exactly one row of the CSV format defined in Table 2 — no more, no less. It must keep writing forever without filling the computer's memory. And it must survive being stopped at any moment without corrupting the log, because the user ends captures with Ctrl+C. The entire file is 23 lines long because the scapy library does the heavy lifting; your lines only decide what to keep and where to write it. One practical fact to state at the defense: sniffing raw traffic requires administrator rights, which is why the script is always run with sudo.

### 2.2 The imports (lines 1-2)

```python
from scapy.all import sniff, ARP
import csv, time, os, sys
```

The first line pulls two names out of scapy, the standard Python library for crafting and dissecting network packets. sniff is the capture engine: a function that opens an interface, applies a filter, and hands you every matching packet. ARP is a packet layer class: scapy parses each captured frame into stacked layers (Ethernet, ARP, IP, ...) and ARP is the handle for the address-resolution layer we care about. If someone asks what scapy is, the honest answer is: a library that lets Python build and read raw network packets without writing raw sockets by hand.

The second line is four tools from the standard library in one import. csv writes the log rows in proper CSV form (handling quoting and the newline subtleties for us). time gives us time.time(), the wall-clock timestamp. os is needed to check whether the log file already exists and to create the data/ folder (fix #1). sys gives access to sys.argv, the command-line arguments, so the user can optionally name a network interface.

### 2.3 Constants and the optional interface (lines 5-7)

```python
LOG_FILE = "data/arp_log.csv"

IFACE = sys.argv[1] if len(sys.argv) > 1 else None
```

LOG_FILE is a relative path: data/arp_log.csv is resolved against the directory you run the script from, not against the script's location. That is why the README insists on always running the scripts from the project directory ~/dai-ai-project — if you ran it from your home folder, the log would silently appear in ~/data instead. This path is the data contract of the whole project: train_ai.py and smart_engine.py read the exact same string.

IFACE demonstrates the conditional expression (also called the ternary): value_if_true if condition else value_if_false. sys.argv is the list of command-line words; argv[0] is always the script name itself, so the user's first real argument lives at argv[1] — hence the length check len(sys.argv) > 1 before touching it. When you run sudo python3 capture_arp.py eth0, IFACE becomes the string eth0; without an argument it stays None, which scapy reads as please use the default interface. Choosing an interface explicitly matters on machines with several adapters (wired, wireless, virtual), because sniffing the wrong one would capture nothing.

### 2.4 Creating the log file with its header (lines 10-14)

```python
if not os.path.exists(LOG_FILE):
    os.makedirs(os.path.dirname(LOG_FILE) or ".", exist_ok=True)  # E-DAI fix: create data/ if missing
    with open(LOG_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "op","src_ip","src_mac","dst_ip","dst_mac"])
```

This block runs once, before sniffing starts, and its guard is the whole point: if the log file does not yet exist, we create it together with its header row; if it does exist, we skip the block entirely and leave the file untouched, because the header is already in there and the next section will append to it. That asymmetric behavior is what makes the append workflow possible — many capture sessions can pile up in one file without duplicating the header.

Line 11 is fix #1 and deserves a slow reading. os.path.dirname("data/arp_log.csv") returns the folder part, data. The or "." covers the case where the path has no folder part at all — dirname would return an empty string, and os.makedirs("") would crash — so an empty result is replaced by the current directory. exist_ok=True tells makedirs not to complain if the folder already exists. Without this line, the very first run on a fresh clone died with FileNotFoundError because open() cannot create folders, only files.

Line 12 opens the file in write mode ("w" — create from scratch, which is safe because the guard told us the file is new). The newline="" argument is a CSV-specific incantation: the csv module writes \r\n row terminators itself, and if the file object also translated newlines, you would get doubled blank lines between rows on some platforms. The Python csv documentation prescribes exactly this form, and being able to cite that at the defense is worth a lot. Lines 13 and 14 then create a csv.writer around the open file and write the six header names from Table 2 — the header is literally the data contract, written down in the very first row of the very first file.

### 2.5 The packet handler (lines 15-21)

```python
def handle_packet(pkt):
    if ARP in pkt:
        arp = pkt[ARP]
        row = [time.time(), arp.op,arp.psrc, arp.hwsrc, arp.pdst, arp.hwdst]
        print(row)
        with open(LOG_FILE, "a" , newline="") as f:
            csv.writer(f).writerow(row)
```

handle_packet is a callback: we never call it ourselves. The sniff() call at the end of the file will invoke it once per captured packet, passing the packet as the parameter pkt — a scapy packet object that behaves like a stack of layers. Line 16 is the gatekeeper: `if ARP in pkt` uses the in operator to ask whether an ARP layer exists anywhere in this packet. The kernel-level filter in sniff already removes almost everything non-ARP, but the test makes the function safe even if the filter were relaxed, and it documents the intent in code.

Line 17 extracts the ARP layer: pkt[ARP] is layer indexing — give me the ARP part of this packet as an object with named fields. Line 18 then builds the row in exactly the header's column order, and this is the line to explain slowest at the defense. time.time() returns the current moment as a float: seconds since 1 January 1970 (the Unix epoch). Floats matter because differences between two timestamps give durations in seconds with fraction precision — that is what packet_rate is computed from later. arp.op is the opcode (1 request, 2 reply). The next four fields are read straight from the ARP header: psrc and hwsrc are the sender's claimed IP and MAC, pdst and hwdst the target's. Remember the semantics: in a forged is-at reply, psrc is the IP being stolen and hwsrc is the attacker's fake MAC — the lie itself is what we log, which is exactly what the detector needs to see.

Lines 19-21 deliver the row to its two consumers. print(row) is immediate human feedback in the terminal — during a live demo you see every packet scroll by, which also proves capture works. The with statement opens LOG_FILE in append mode ("a" — write at the end, create the file if missing) and, crucially, closes it at the end of every single packet, because with-blocks close their file deterministically on exit. Writing and closing per packet costs a little performance but buys robustness: if you press Ctrl+C mid-capture, no buffered data is lost, and any other process (the engine!) can read the file at any instant. csv.writer(f).writerow(row) builds a throwaway writer and appends one properly escaped CSV line.

### 2.6 Starting the sniffer (lines 22-23)

```python
print(f"Starting ARP capture on {IFACE or 'default'}... Press Ctrl+C to stop.")
sniff(iface=IFACE , filter="arp" , prn=handle_packet, store=0)
```

Line 22 is cosmetic but teaches an idiom. The f-string interpolates IFACE into the greeting, and `{IFACE or 'default'}` uses or as a default selector: or returns its first truthy operand, so a real interface name is shown as-is, while None (falsy) falls through to the word default. It is the friendlier cousin of the ternary you saw in line 7.

Line 23 is where everything comes together, and each of its four keyword arguments is an exam question. iface=IFACE names the network card (None lets scapy pick). filter="arp" is a BPF filter — a tiny kernel-level program that discards non-ARP frames before they ever reach Python, which is why a busy network does not melt the CPU. prn=handle_packet registers the callback from section 2.5: sniff calls it for every packet that survives the filter. store=0 tells scapy not to keep the packets it has seen — without it, scapy accumulates every packet in a Python list and a one-hour capture would eat your RAM; with it, packets are handled and forgotten. The sniff call never returns on its own; you stop it with Ctrl+C, Python raises KeyboardInterrupt, and the log is safe because each row was already appended and closed.

**Professor's note.** The append-forever design is a deliberate workflow decision, not an accident: train once on a clean window, keep the capture running through the attack, and let the engine re-read the file. The price is that old attack packets stay in the file — which is exactly why train_ai.py (fixes #7 and #8) refuses to train on suspicious rows, and why the README's workflow says to delete the CSV before a clean training capture.

## 3. extract_features.py, Line by Line

### 3.1 From packets to behaviour numbers

A machine-learning model cannot read packets; it can only read numbers. This file is the translator: it collapses any number of ARP rows belonging to one claimed IP into a behaviour card of four numbers — packets_sent, mac_count, packet_rate and reply_ratio. Each number is chosen because attacks move it. packets_sent exposes floods by volume, mac_count exposes spoofing by counting how many different MACs claim the same IP, packet_rate exposes machine-generated bursts, and reply_ratio exposes the reply-heavy traffic that spoofing tools produce (real hosts ask questions too; attack tools mostly answer). The four cards are the vocabulary of everything that follows: the model was fenced around them, and the engine reasons with them.

### 3.2 Imports, constants, and a pure function (lines 1-7)

```python
import pandas as pd

INPUT_FILE = "data/arp_log.csv"
OUTPUT_FILE = "data/features.csv"

def extract_features(raw_df):
```

pandas is the tabular-data library of the Python world: its DataFrame is an in-memory table with named columns, and groupby, used in a moment, is its most powerful aggregation tool. The two constants repeat the data contract — the script is a standalone command-line tool that reads the raw log and writes a human-readable features file. Note the asymmetry with the engine later: train_ai.py and smart_engine.py do not read features.csv; they both import and call this same function instead, so training and detection always compute features with literally the same code.

def extract_features(raw_df): defines the function that both consumers use. The parameter raw_df is a DataFrame holding the raw CSV rows. This is a pure function in spirit: everything it needs arrives through the parameter, nothing is read from disk or globals inside it. Purity is why it can be reused unchanged in two different programs — and reuse of one feature definition is not a convenience here, it is a correctness requirement: if training and detection computed features differently, the model would be judged on numbers from a different world.

### 3.3 The groupby ledger (lines 9-16)

```python
features = raw_df.groupby("src_ip").agg(
    packets_sent=("timestamp", "count"),
    mac_count=("src_mac", "nunique"),
    first_seen=("timestamp", "min"),
    last_seen=("timestamp", "max"),
    requests=("op", lambda x: (x == 1).sum()),
    replies=("op", lambda x: (x == 2).sum()),
).reset_index()
```

This is the heart of the file, and the concept to name is split-apply-combine. groupby("src_ip") splits all rows into one pile per claimed IP address. .agg(...) then applies an aggregation to each pile and combines the results into a new table with one row per IP. Each keyword argument is a named aggregation: the name on the left becomes a column in the result, and the tuple (column, function) says which source column to feed through which function. So the resulting features table has one row per IP with these seven columns.

Take the aggregations one by one. packets_sent counts non-missing timestamp values — since every row has a timestamp, this is simply the number of packets that claimed this IP. mac_count is nunique on src_mac: the number of distinct MAC addresses that claimed this IP; for an honest device it stays 1 forever, and 2 or more is the spoofing signature — that single number carries the whole detection logic later. first_seen and last_seen take the minimum and maximum timestamp, giving each IP an activity window. requests and replies use lambdas: a lambda is a small anonymous function, here receiving the group's op column as x; the expression (x == 1) builds a Boolean Series that is True for every request, and .sum() counts the Trues (True is 1 in arithmetic). Opcode 1 is a who-has question, opcode 2 an is-at answer — so requests and replies split each pile by conversation role.

Finally reset_index(): after a groupby, the group keys live in the table's index (its row labels), not in an ordinary column. reset_index() promotes src_ip back to a real column. Without it, the later line row["src_ip"] in the engine would fail — the name would only exist as an index label, and iterrows would not surface it as a field. It is one call, but the engine's loop depends on it.

### 3.4 Duration and the honest packet rate (lines 18-26)

```python
features["active_duration"] = features["last_seen"] - features["first_seen"]
# E-DAI fix: a host whose packets all share one timestamp (e.g. a single ARP
# packet in the whole capture) is rated over the CAPTURE window, not a
# fictitious 1-second window — otherwise one quiet packet looks like a
# 1.0 pps burst and a silent legit device (printer, idle host) can be
# scored as a strong anomaly.
capture_span = raw_df["timestamp"].max() - raw_df["timestamp"].min()
rate_span = features["active_duration"].replace(0, capture_span if capture_span > 0 else 1.0)
features["packet_rate"] = features["packets_sent"] / rate_span
```

Line 18 computes each IP's active window as last_seen minus first_seen. This is vectorized arithmetic: the minus acts on whole columns at once, element by element, no loop needed — worth saying, because writing this with a for-loop over rows is the classic beginner mistake that pandas exists to prevent.

Lines 24-26 are fix #6 and encode a small but instructive lesson in honest measurement. A device that sent exactly one packet — or all its packets at the same instant — has active_duration 0, and dividing by zero is forbidden. The original code replaced 0 with the literal 1.0, rating a single packet as 1.0 packets per second. That number is a lie: one ARP in a 60-second capture is not a per-second burst, it is near silence. Worse, 1.0 pps sits above every real host's rate in this project's captures (0.16-0.35 pps) and above the synthetic normal ceiling (0.5 pps), so the model sees a single quiet printer as a machine-speed burst. Since fix #5 allows the engine to block strongly anomalous hosts, such a lie could get an innocent device banned — measurement honesty became a safety property.

The fixed code measures instead of guessing. capture_span is the whole observation window: the newest timestamp in the entire log minus the oldest. rate_span starts from active_duration and replaces its zeros with capture_span — so a single-packet host is rated as packets sent across the full capture (1 packet in 60 seconds = 0.017 pps, deep inside normal). The ternary capture_span if capture_span > 0 else 1.0 guards the degenerate case where the whole capture is one instant (a two-row test log), falling back to the old 1.0 denominator so the code can never attempt division by zero. packet_rate is then packets divided by that span, vectorized like line 18.

### 3.5 reply_ratio and the return (lines 27-29)

```python
features["reply_ratio"] = features["replies"] / features["packets_sent"]

return features
```

reply_ratio is the share of this IP's packets that were answers rather than questions. The denominator cannot be zero: a group in a groupby exists only because at least one row belongs to it, so packets_sent is at least 1 — a small but real proof you can give if asked about division-by-zero safety. The ratio lives between 0 and 1. Honest hosts scatter across the low range because normal networking asks many questions; the attack tool in this project answered ten times out of ten (ratio 1.0), and the forged-traffic card stood out on this axis too. The function ends by returning the whole table — its only output, consumed by both callers.

### 3.6 Running it as a script (lines 33-41)

```python
if __name__ == "__main__":
    df = pd.read_csv(INPUT_FILE)
    print(f"Loaded {len(df)} ARP packets")

    features = extract_features(df)

    features.to_csv(OUTPUT_FILE, index=False)
    print(f"\nSaved features for {len(features)} IPs to {OUTPUT_FILE}\n")
    print(features.to_string())
```

The guard on line 33 is one of the most important idioms in Python. When a file is run directly (python3 extract_features.py), the built-in variable __name__ equals the string "__main__" and the block executes. When the file is imported (as train_ai.py and smart_engine.py do), __name__ equals the module name, the block is skipped, and importing merely defines the function. That is how one file can be both a library and a command-line tool without side effects leaking into its importers.

Inside the block, pd.read_csv turns the CSV back into a DataFrame, len(df) counts its rows, and the feature extraction is the same single function call the engine uses. to_csv(OUTPUT_FILE, index=False) writes the features table; index=False suppresses pandas' automatic row-number column so the CSV contains exactly the named columns. The last print uses to_string() because pandas' default display truncates wide or long tables for readability — to_string() forces the complete table, which here doubles as a quick audit: after every capture you can eyeball each IP's behaviour card before trusting anything downstream.

## 4. train_ai.py, Line by Line

### 4.1 One-Class SVM in plain words

Before the lines, the model. A supervised classifier needs examples of both classes — normal and attack — but this project deliberately refuses to collect attacks; it wants to work on any network without a label-collection campaign. One-class methods solve this: they look only at normal examples and draw the tightest region (a fence) that contains them. At detection time, anything outside the fence is declared an outlier. The One-Class SVM draws that fence in an enlarged mathematical space where complicated, curved boundaries become possible, and it tolerates a small share of dirty training points by design — the nu parameter says what percentage may fall outside the fence without derailing it. You can therefore describe the whole training phase in one sentence: show the model what a quiet network looks like, and let it generalize a boundary around that.

Two hyperparameters will be named in the code and must be defensible. kernel="rbf" chooses the curved-fence geometry (the radial basis function measures similarity by distance, so nearby points reinforce each other and the fence can wrap around clusters). nu=0.05 sets the tolerated outside fraction to about five percent — which, as the 2026-11-30 incident showed, is exactly the slack that let the model survive one polluted training row and still flag it at detection time. gamma="scale" lets scikit-learn derive the fence's width from the data's spread instead of a hand-picked constant.

### 4.2 The imports (lines 1-9)

```python
import pandas as pd
import joblib
import numpy as np
import os  # E-DAI fix: ensure ai/ exists before saving the model
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from extract_features import extract_features

RAW_LOG = "data/arp_log.csv"
```

Six imports, each with a distinct job. pandas handles the tables. numpy (as np) provides array mathematics and — importantly for line 52 — the random number generator. joblib is scikit-learn's serialization library: it takes live Python objects (a fitted model, a fitted scaler) and writes them to a file that another program can load back; the project's model file ai/model.pkl is a joblib pickle, and the pkl extension says exactly that. os arrives with fix #2 for the same reason as fix #1: creating a folder before writing into it.

The two scikit-learn imports bring the actors of the chapter. OneClassSVM is the fence-builder itself; StandardScaler is the normalizer that will put all four features on a common scale before distances are measured (section 4.6 explains why this is not optional). The last import is the code-reuse decision from Chapter 3: this file does not re-implement feature extraction, it imports the very function the engine will use. RAW_LOG closes the setup with the same data-contract path used everywhere else.

### 4.3 Loading and filtering: only clean rows may teach (lines 12-34)

```python
print("Loading raw ARP log...")
raw = pd.read_csv(RAW_LOG)

features = extract_features(raw)
print(f"Extracted features for {len(features)} IPs")

FLOOD_PACKETS_THRESHOLD = 50
# E-DAI fix: never train on an IP claimed by more than one MAC — that is the
# spoofing signature itself, and feeding it in as "normal" teaches the model
# that spoofed traffic is ordinary (capture_arp.py appends to the same CSV,
# so an old attack capture can still be in the training log).
# E-DAI fix #8: anything faster than the synthetic "normal" rate ceiling is
# machine-generated by the project's own feature definition and must never
# anchor the model either — in the real Kali run of 2026-11-30 the training
# capture was polluted by the 10-packet spoof (~2.2 pps, reply_ratio 1.0)
# with mac_count = 1, so only this rate cutoff removes it from training.
SYNTHETIC_RATE_MAX = 0.5
normal_mask = ((features["packets_sent"] <= FLOOD_PACKETS_THRESHOLD)
               & (features["mac_count"] <= 1)
               & (features["packet_rate"] <= SYNTHETIC_RATE_MAX))
features_normal = features[normal_mask].copy()
```

The script style here is top-to-bottom module code: it runs immediately when executed, no function wrapper, because training is a one-command operation. It reads the raw log, extracts features with the shared function, and announces how many IPs it found. Then comes the policy number: FLOOD_PACKETS_THRESHOLD = 50 lives two lives — here as training hygiene (rows above 50 packets are presumed floods and excluded from normal) and later in smart_engine.py as the flooding detection rule. Using one constant for both is deliberate: training and detection must speak the same language about what counts as a flood.

normal_mask is a Boolean Series — one True or False per IP row — built from three conditions joined by &, which is the elementwise logical AND for pandas (the regular word and does not work on Series; and the parentheses are mandatory because & binds tighter than <=). Read the three conditions as attack signatures. Condition one keeps only IPs with at most 50 packets: obvious floods cannot teach the model what normal is. Condition two keeps only single-MAC IPs: an IP claimed by two different MACs is the definition of spoofing in this system, and such a row must never anchor the fence (fix #7). Condition three, fix #8, keeps only IPs at or below SYNTHETIC_RATE_MAX = 0.5 pps — anything faster is machine-generated by the project's own feature table. This condition exists because of a real event: on 2026-11-30 the training capture still contained the 10 spoof packets (~2.2 pps, reply_ratio 1.0), and although the spoofing filter could not see it (the silent gateway meant mac_count = 1), the rate condition alone removes it.

Line 34 applies the mask: features[normal_mask] is Boolean indexing — keep the rows where the mask is True. The .copy() afterwards is a pandas courtesy: it detaches the selection into an independent DataFrame so that later edits cannot silently write through to the original table (and it silences pandas' SettingWithCopyWarning, which would otherwise appear the moment we modified the slice).

### 4.4 Showing what was removed and kept (lines 36-45)

```python
removed = features[~normal_mask]
print(f"\nBaseline filtering:")
print(f"  Total IPs        : {len(features)}")
print(f"  Kept as normal   : {len(features_normal)}")
print(f"  Removed (attack) : {len(features) - len(features_normal)}")
if not removed.empty:
    # E-DAI fix #8: show WHAT was removed, so polluted training is visible
    # instead of hiding behind a bare "Removed (attack): 0" count.
    print(f"\nRemoved IPs:\n{removed[['src_ip', 'packets_sent', 'mac_count', 'packet_rate', 'reply_ratio']].to_string(index=False)}")
print(f"\nKept IPs:\n{features_normal[['src_ip', 'packets_sent', 'reply_ratio']].to_string(index=False)}")
```

Line 36 is the complement: the tilde ~ is elementwise logical NOT, so removed holds exactly the rows the model will never see. The four count lines print the accounting (total, kept, removed difference), which during the defense is your window into training hygiene: the 2026-11-30 run famously printed Removed (attack): 0 while an attack row sat in the kept set — fix #8 exists so that never happens silently again.

The if not removed.empty: block is the visibility half of fix #8. Every DataFrame carries an .empty attribute (True when it has no rows); only when something was actually removed does the script print the removed IPs together with their full behaviour cards — the double-bracket selection removed[[...]] picks several columns at once and returns a smaller DataFrame, and to_string(index=False) prints it complete without the artificial index column. After that, the kept IPs are printed the same way. In a defense demo this printout is your cleanliness certificate: a clean capture shows all kept rows with mac_count 1 and modest rates, and nothing above the ceiling.

### 4.5 Real rows plus 300 synthetic ones (lines 48-61)

```python
FEATURES = ["packets_sent", "mac_count", "packet_rate", "reply_ratio"]

X_real = features_normal[FEATURES]

np.random.seed(42)
X_synthetic = pd.DataFrame({
    "packets_sent": np.random.randint(1, 30, 300),
    "mac_count":    np.ones(300),
    "packet_rate":  np.random.uniform(0.001, SYNTHETIC_RATE_MAX, 300),  # E-DAI fix: widened to cover real ~60s capture rates (0.05-0.5 pps); the old 0.001-0.1 range made every real host score as an anomaly. SYNTHETIC_RATE_MAX is shared with the training filter (fix #8).
    "reply_ratio":  np.random.uniform(0.1, 0.9, 300),
})

X_train = pd.concat([X_real, X_synthetic], ignore_index=True)
print(f"\nTraining data: {len(X_real)} real + {len(X_synthetic)} synthetic = {len(X_train)} rows")
```

FEATURES on line 48 is the model's field of view: four columns, in this exact order. The order is load-bearing — scikit-learn works on positional arrays and does not remember column names, so row["mac_count"] must land in position 2 at training time and at detection time alike. The engine repeats this identical list for that reason, and changing the order here without changing it there would silently scramble every prediction. X_real on line 50 is the column projection: the kept rows reduced to exactly those four columns, dropping bookkeeping columns like first_seen.

Line 52 deserves its own sentence at the defense: np.random.seed(42) fixes the random generator's starting state, which makes the 300 synthetic rows identical on every run. Training an AI on a student laptop during a defense must be reproducible — re-running the script twice must produce the same model, or you could not explain which numbers the fence was built from. The number 42 itself is an inside joke from science fiction, not a tuned value; any constant seed would do.

The synthetic block manufactures 300 fake-but-plausible normal devices. randint(1, 30, 300) draws packet counts between 1 and 29 — ordinary chatter volumes. np.ones(300) sets mac_count to 1 for every synthetic row, and this is an assumption written in data: normal means one voice per IP. The rate column draws uniformly between 0.001 and SYNTHETIC_RATE_MAX — sharing the constant with the training filter is the point of fix #8: the fence's ceiling and the filter's ceiling can never drift apart. (The comment records fix #3: the original ceiling of 0.1 pps sat below the real hosts' 0.16-0.35 pps, so with the old range every real device looked anomalous and only the ignore-guard saved them.) reply_ratio between 0.1 and 0.9 encodes that honest hosts both ask and answer. Why manufacture data at all? A one-minute capture yields three to six real rows — far too few to fit a boundary; 300 jittered normals anchor the normal region while the handful of real rows pull it toward this network's specifics. pd.concat glues real on top of synthetic, and ignore_index=True renumbers rows 0..N-1 so the concatenated table has a clean positional index.

### 4.6 Scaling: one ruler for every number (lines 64-66)

```python
print("Scaling features...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
```

StandardScaler transforms each column independently to z-scores: from every value it subtracts that column's mean and divides by its standard deviation, so every column ends with mean 0 and spread 1. The method name fit_transform says both halves in one call: fit learns the means and standard deviations from the training table; transform applies them. It matters conceptually that fit happens here and only here — these learned numbers are frozen into the scaler object and reused forever by the engine, never re-learned on live data.

Why scale at all? The RBF kernel measures similarity as a decreasing function of the distance between two points. Distances add up column by column, and the columns live on wildly different ranges: packets_sent runs from 1 to about 30, packet_rate from 0.001 to a few units. Unscaled, distance would be dominated by whichever column has the biggest numbers, and the other three features would be mathematical noise. Scaling gives every feature equal voting power in the geometry — you scale so that behaviour, not unit choice, decides the fence.

### 4.7 Fitting the model and saving the contract (lines 69-76)

```python
print("Training One-Class SVM...")
model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.05)
model.fit(X_train_scaled)

os.makedirs("ai", exist_ok=True)  # E-DAI fix: create ai/ if missing
joblib.dump({"scaler": scaler, "model": model}, "ai/model.pkl")
print("\nSuccess! Scaler and AI Model saved to ai/model.pkl")
```

Line 70 builds the model with the three hyperparameters defended in section 4.1: an RBF kernel (curved fences), gamma="scale" (fence width derived from the data's variance — scikit-learn's documented default heuristic), and nu=0.05 (about five percent of training points may sit outside the fence; this slack is why one polluted row in the 2026-11-30 run could not drag the whole fence around itself). Line 71 is the actual learning: fit scans the 300-plus scaled rows and produces the decision boundary, stored entirely inside the model object.

The save block closes the chapter with the file's contract. Fix #2 recreates the ai/ folder if needed (the identical lesson as fix #1). joblib.dump then serializes not two separate files but one dictionary: {"scaler": ..., "model": ...} written to ai/model.pkl. Saving them together under explicit keys is deliberate — the engine will load this dict and fetch the two objects by name, and because the scaler carries the frozen means and standard deviations, shipping both together guarantees that detection always scales live data with training's numbers. If you save the model without the scaler, the whole pipeline is meaningless; the dict-in-one-file design makes that mistake impossible.

**Professor's note.** You may be asked why there is no train/test split here. Because there are no labels, there is nothing to compute an accuracy against; validation in this project is behavioural — replaying known attacks through the finished pipeline (the two-phase sandbox test and your real Kali runs) and checking the verdicts. That is also the honest answer to how the threshold -1.0 and the margin numbers in Chapter 6 were obtained.

## 5. smart_engine.py, Line by Line

### 5.1 The courtroom picture

The engine is the largest file and the place where every earlier artefact is consumed, so a picture helps. Think of a courtroom. The trusted baseline is the character witness: it testifies which MAC usually speaks for an IP, based on who sent most of the traffic (the Dominance Ratio). The AI is the forensic expert: it examines each IP's behaviour card against the fence learned in Chapter 4 and reports a signed margin. The decision ladder is the judge: it weighs witness testimony against the expert report using fixed rules. iptables is the bailiff: it physically removes the offender from the room. And SQLite is the case file: every verdict, with its evidence (the score) and its reasoning (the reason string), is recorded permanently. Keeping these five roles in your head makes all 193 lines walkable.

### 5.2 Imports, paths, and the veto threshold (lines 1-21)

```python
import pandas as pd
import joblib
import sqlite3
import subprocess
import datetime
import os
import sys
from extract_features import extract_features

DB_PATH     = "smart_table.db"
MODEL_PATH  = "ai/model.pkl"
RAW_LOG     = "data/arp_log.csv"
# E-DAI fix: AI veto over a poisoned baseline. If the legitimate device is
# silent during the capture (crashed victim VM, quiet NAT gateway), the
# attacker is the ONLY voice claiming its IP, wins the Dominance Ratio, and
# gets marked "trusted". A decision_function score below this threshold
# vetoes that trust verdict. Calibration: real hosts in our captures score
# > -0.06, the fake_attacker spoof scored -2.539, so -1.0 sits an order of
# magnitude between them.
STRONG_ANOMALY_SCORE = -1.0
```

The imports assemble the courtroom. pandas re-reads the raw log; joblib opens ai/model.pkl; sqlite3 is Python's built-in interface to SQLite, a complete SQL database stored in a single file (smart_table.db) with no server to install — the audit trail. subprocess lets Python launch external programs as if typed into a shell, which is how iptables rules get applied; datetime makes timestamps; os checks that files exist. The from-import brings the shared feature function one last time. One honest remark you can volunteer at the defense: sys is imported on line 7 but never used — a harmless leftover from earlier versions, and removing it is safe.

The three path constants repeat the data contract for the last time: the raw log in, the model in, the database out. STRONG_ANOMALY_SCORE = -1.0 is fix #5's policy constant and the most defensible number in the project if you can recite its calibration. It is the veto trigger: any AI margin below it is treated as an overwhelmingly strong anomaly even if the baseline voted to trust the IP. The number was not guessed — it sits between the two families of scores the project has actually measured: real hosts scored -0.022 to +0.155 in the 2026-11-30 run (and never below -0.06 anywhere), while the forged spoof scored -2.539 and -1.255 in the two real runs. When an examiner asks why -1.0, the answer is: because the evidence shows a tenfold gap between how normal traffic and forged traffic score, and the threshold divides exactly in that gap.

### 5.3 Building the trusted baseline (lines 25-35)

```python
def build_trusted_baseline(raw_logs, dominance_ratio=3.0):
    baseline = {}
    for ip, group in raw_logs.groupby("src_ip"):
        mac_counts = group["src_mac"].value_counts()
        if len(mac_counts) == 1:
            baseline[ip] = mac_counts.index[0]
        elif mac_counts.iloc[0] >= dominance_ratio * mac_counts.iloc[1]:
            baseline[ip] = mac_counts.index[0]
        else:
            baseline[ip] = None
    return baseline
```

This function is the character witness, and it is pure voting. The signature has a default argument, dominance_ratio=3.0: callers may override the policy, but nobody does — 3.0 is the number the README defends. The empty dictionary baseline will map each IP to either a MAC string (trusted) or None (ambiguous). Iterating a groupby yields (key, sub-table) pairs — for every claimed IP we get its pile of raw rows as group.

value_counts() counts the occurrences of each distinct src_mac in the pile and returns a Series sorted from most frequent to least frequent. Three cases follow. If the Series has length 1, exactly one MAC ever claimed this IP — a single voice is trusted outright (this is the honest case for most devices, and, as you will see, also the poisoned case that fix #5 exists for). Otherwise there is a contest, and .iloc compares the two loudest voices positionally: iloc[0] is the top count and iloc[1] the runner-up (iloc indexes by row position, while .index[0] fetches the label of the first row — the MAC itself). The dominance rule says the winner is trusted only if it out-shouts the runner-up at least three to one; the design assumption, which you should quote verbatim, is that the legitimate owner of an IP sends the majority of its traffic, while legitimate MAC changes (a NIC swap, a VM migration) are rare, minority events and active spoofing produces persistent contention that fails the ratio. If neither of the two cases holds — two voices of comparable volume — the IP is marked None: ambiguous, trusted by nobody. The engine resolves ambiguity later by accusing the minority MAC.

**Professor's note.** Voting assumes the real device is present and loud. If it is silent — a crashed VM, a quiet NAT gateway — the attacker becomes the only voice and wins the vote with mac_count = 1. The baseline print on screen will happily list the attacker's MAC as trusted. That is not a bug in this function; it is the known limit of majority voting, and it is why the AI veto (section 5.8) can overturn a trust verdict.

### 5.4 Blocking a MAC address safely (lines 39-54)

```python
def block_mac(mac):
    check = ["sudo", "iptables", "-C", "INPUT", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
    insert = ["sudo", "iptables", "-I", "INPUT", "-m", "mac", "--mac-source", mac, "-j", "DROP"]

    try:
        already = subprocess.run(check, capture_output=True).returncode == 0
        if already:
            print(f"  [i] Rule already present for {mac}, skipping insert.")
            return True
        subprocess.run(insert, check=True, capture_output=True)
        print(f"  [+] Blocked MAC: {mac}")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError) as e:  # E-DAI fix: also handle missing sudo/iptables
        stderr = getattr(e, "stderr", None)
        print(f"  [!] iptables failed for {mac}: {stderr.decode().strip() if stderr else e}")
        return False
```

The two command lists are the iptables grammar, written as Python lists of strings. Using a list (not one shell string) is a security decision: each element is passed to the operating system as a separate argument with no shell parsing in between, so a hostile or malformed MAC string can never smuggle in extra commands — this is the no-shell-injection answer. Reading the insert rule out loud: sudo iptables -I INPUT -m mac --mac-source MAC -j DROP means insert (-I) at the top of the INPUT chain (rules are checked top-down, so inserting first makes the ban take effect immediately) a rule using the mac matcher (-m mac) that matches packets whose link-layer source is that hardware address (--mac-source) and drops them silently (-j DROP). Blocking by MAC rather than IP is itself a defense point: an ARP attacker can abandon an IP address in one packet, but its network card keeps the same hardware identity.

The function is deliberately idempotent — running it twice must not create two rules. The check command uses -C, iptables' rule-existence query, and subprocess.run returns a CompletedProcess object whose returncode is zero exactly when the rule exists. If present, the function says so and returns True without touching the firewall again. Otherwise the insert runs with check=True, which tells subprocess.run to raise CalledProcessError if the command exits with an error — the exception carries the command's stderr output with it. capture_output=True on both calls collects stdout/stderr into the result instead of letting them print, so the console stays clean.

The except clause catches two failure species at once (fix #4 added the second). CalledProcessError covers a real iptables rejection; FileNotFoundError covers sudo or iptables not existing at all — the sandbox test environment had no sudo, and without the fix a dry-run would crash instead of degrading gracefully. getattr(e, "stderr", None) reads the stderr attribute if the exception has one (CalledProcessError does, FileNotFoundError does not) and returns None otherwise — getattr-with-default is the polite way to probe attributes that may not exist. The final print uses a conditional expression: if stderr exists, decode the bytes and strip whitespace for readable output; otherwise print the exception itself. Returning False lets the caller know enforcement failed even though the verdict was recorded — detection and enforcement are deliberately decoupled.

### 5.5 Starting the scan: checks, model, database (lines 58-98)

```python
def run_smart_dai():
    print("--- Starting E-DAI Smart Engine ---")

    if not os.path.exists(MODEL_PATH):
        print(f"[!] Model not found at {MODEL_PATH}. Run train_ai.py first.")
        return
    if not os.path.exists(RAW_LOG):
        print(f"[!] Raw log not found at {RAW_LOG}. Run capture_arp.py first.")
        return
    model_data = joblib.load(MODEL_PATH)
    scaler = model_data["scaler"]
    model  = model_data["model"]

    try:
        raw_logs = pd.read_csv(RAW_LOG)
    except Exception as e:
        print(f"[!] Could not read {RAW_LOG}: {e}")
        return

    if raw_logs.empty:
        print("[!] Raw log is empty.")
        return
    features = extract_features(raw_logs)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    scan_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT, ip_address TEXT, mac_address TEXT,
            status TEXT, reason TEXT, decision_score REAL, timestamp DATETIME
        )
    ''')
```

The startup section is a lesson in failing fast with actionable messages. Before touching anything, two existence checks: no model means the user forgot train_ai.py; no raw log means capture_arp.py never ran or was deleted. In both cases the engine prints the missing artifact and the exact command to fix it, then returns — an engine that cannot do its job should say why in one line, not die in a stack trace. joblib.load then restores the dictionary saved in Chapter 4, and the two objects are fetched by key: the scaler (frozen means and standard deviations) and the model (the fence). This unpacking is the train-to-detect contract in executable form.

Reading the CSV is wrapped in try/except because log files can be truncated, hand-edited or corrupted, and a garbled file should produce a message, not a traceback. The .empty check closes a subtler hole: if the capture stopped before a single packet arrived, an engine without this guard would compute zero features, find nothing to flag, and declare the network clean — a false all-clear printed through pure emptiness. Refusing to run is the correct behaviour.

Then the paperwork begins. sqlite3.connect opens (or creates) the database file; a cursor is the object through which SQL statements are sent. scan_id is the current time formatted as YYYYMMDD_HH%M%S (for example 20261130_084710); because every field is zero-padded, sorting the strings alphabetically sorts them chronologically, and every database row of one scan carries the same id — scans are queryable, replayable groups. The CREATE TABLE statement uses IF NOT EXISTS so repeated scans reuse one table, and each column has a role worth reciting: id is an auto-incrementing primary key (SQLite hands out 1, 2, 3... automatically per insert); scan_id groups a run; ip_address and mac_address record who was judged; status is the verdict (Blocked or Trusted); reason is the human-readable justification; decision_score REAL stores the AI margin as a floating-point number — which is what lets you re-tune the veto threshold later and re-evaluate old scans without re-running a single attack; timestamp records the verdict instant in ISO format.

### 5.6 Printing the baseline (lines 101-104)

```python
print("\n--- Trusted Baseline ---")
trusted_baseline = build_trusted_baseline(raw_logs)
for ip, mac in trusted_baseline.items():
    print(f"  {ip:18s} -> {mac if mac else '(ambiguous)'}")
```

The witness testifies first — on screen as well as in the design. .items() walks the dictionary as (key, value) pairs, and the f-string does two formatting jobs at once: {ip:18s} pads the IP into a field of at least 18 characters (the s means string; shorter names get left-aligned spaces, so the arrows line up into a column), and the conditional expression mac if mac else '(ambiguous)' prints None — a falsy value — as the readable word ambiguous rather than the word None. In your real 2026-11-30 run this section printed 192.168.75.2 -> 00:11:22:33:44:55, and being able to say why that line is displayed even though the verdict later overrides it is important: the baseline printout is evidence presentation (what the vote saw), while the verdict comes after the AI has examined the same evidence.

### 5.7 Preparing each IP for judgement (lines 107-119)

```python
print("\n--- AI Analyzing Live Network Traffic ---")
FEATURES = ["packets_sent", "mac_count", "packet_rate", "reply_ratio"]

for _, row in features.iterrows():
    ip           = row["src_ip"]
    macs_for_ip  = raw_logs.loc[raw_logs["src_ip"] == ip, "src_mac"].unique().tolist()
    trusted_mac  = trusted_baseline.get(ip)

    ai_input = row[FEATURES].to_frame().T
    ai_input_scaled = scaler.transform(ai_input)
    prediction = model.predict(ai_input_scaled)[0]
    decision_score = float(model.decision_function(ai_input_scaled)[0])
```

The FEATURES list is rewritten here on purpose: it must be character-for-character identical to train_ai.py's list, because scikit-learn arrays are positional — position 1 must mean mac_count in both worlds. This duplication is the pipeline's most fragile point and a good self-critical remark at the defense (a production system would export the list inside model.pkl). The loop uses iterrows(), which yields one (index, Series) pair per IP; the underscore in `for _, row in` is the conventional name for a value we are obliged to receive but choose to ignore.

Three lookups prepare the case per IP. macs_for_ip uses .loc — pandas' label-based selection — with a Boolean mask: raw_logs["src_ip"] == ip builds a True/False Series over all raw rows, .loc keeps the rows where it is True, the second argument keeps only the src_mac column, .unique() collapses it to distinct values in first-seen order, and .tolist() converts the result to an ordinary Python list. trusted_mac uses dict.get, which returns None instead of raising when a key is missing — defensive, though every IP here also appears in the baseline since both were built from the same log.

The last four lines are the AI examination. row[FEATURES] picks the four behaviour numbers out of the row's Series; .to_frame() turns the Series into a one-column table; .T (transpose) flips it into a one-row table — because scikit-learn demands 2D input, and the column names travel with the frame so the numbers land in the right positions. scaler.transform — transform, never fit_transform at detection time — applies training's frozen means and standard deviations to the live numbers; re-fitting here would silently move the fence and is the classic machine-learning bug called data leakage. model.predict returns +1 for inlier or -1 for outlier, wrapped in an array of one element, hence the [0]. decision_function returns the signed margin and is likewise unwrapped; float() converts numpy's float64 into an ordinary Python float for clean printing and tidy database storage. One sentence to memorize: predict gives the verdict, decision_function gives the confidence.

### 5.8 The decision ladder (lines 122-155)

```python
is_attack = False
offender_mac = None
reason = "normal behavior"

if prediction == -1:

    if row["mac_count"] > 1:
        is_attack = True
        if trusted_mac is not None:
            offender_mac = next((m for m in macs_for_ip if m != trusted_mac), macs_for_ip[-1])
        else:
            # E-DAI fix: baseline ambiguous -> the attacker is the minority MAC
            # (fewest packets claiming this IP), not simply the first MAC seen.
            counts = raw_logs.loc[raw_logs["src_ip"] == ip, "src_mac"].value_counts()
            offender_mac = counts.index[-1]
        reason = f"multiple MACs claiming {ip}"
    elif row["packets_sent"] > 50:
        is_attack = True
        offender_mac = macs_for_ip[0]
        reason = f"AI flagged ARP flooding ({row['packets_sent']} packets)"
    else:
        # E-DAI fix: the baseline can be POISONED, not just ambiguous —
        # a strongly anomalous AI score vetoes the trust verdict instead
        # of being silently swallowed.
        if decision_score < STRONG_ANOMALY_SCORE:
            is_attack = True
            offender_mac = trusted_mac if trusted_mac else macs_for_ip[0]
            reason = f"AI vetoed trusted baseline (score {decision_score:+.3f})"
        else:
            reason = f"AI flagged but ignored (score {decision_score:+.3f} within tolerance)"
```

The ladder begins with the presumption of innocence: every IP starts as not an attack, no offender, reason normal behavior — and only an outlier verdict from the AI (prediction == -1) opens the ladder at all. Inliers skip everything and keep their default reason. The ladder's order is itself a design decision: spoofing is checked before flooding, so an IP with many packets and several MACs is reported as spoofing (the more precise diagnosis); each IP receives exactly one label per scan.

Rung one, the spoofing branch: mac_count > 1 means two or more hardware voices claimed this IP, which is the definition of ARP spoofing in this system. Naming the offender needs care. If the baseline trusted a MAC, the attacker must be the other one: the expression next((m for m in macs_for_ip if m != trusted_mac), macs_for_ip[-1]) is worth unpacking slowly — the inner parentheses hold a generator expression that yields every MAC different from the trusted one, and next() consumes that generator and returns its first item; the second argument to next() is a default value used when the generator is empty, here the last-seen MAC, so the line can never raise even on odd inputs. If the baseline was ambiguous (trusted_mac is None), fix #4 applies: value_counts sorts MACs by how many packets each sent, and index[-1] — the last element of the descending Series — is the least-seen voice. That choice is the whole argument of fix #4: the legitimate host speaks most for its own address, so the liar is the minority, not simply the first MAC seen (the original code's rule, which once accused the real gateway).

Rung two, the flooding branch: elif row["packets_sent"] > 50 — the same fifty the trainer uses, one policy in both files. A flood typically comes from a single voice repeating itself, so the offender is macs_for_ip[0], the first-seen (and usually only) MAC, and the reason string embeds the packet count as evidence.

Rung three is fix #5, the most important branch in the project, and it handles the case where the AI flags a single-voice, modest-volume IP — precisely the poisoned-baseline situation of the 2026-11-30 run. The old code unconditionally wrote AI flagged but ignored and moved on. Now the margin is interrogated: if decision_score < STRONG_ANOMALY_SCORE, the AI vetoes the trust verdict, is_attack is set, and — pause on this line, it is counter-intuitive — offender_mac is the trusted MAC itself: trusted_mac if trusted_mac else macs_for_ip[0]. In single-MAC poisoning the only claimant is the liar; the vote did not pick the wrong voice among many, it trusted the only voice there was, and that voice is the attacker. The reason string embeds the score with the + flag ({decision_score:+.3f} prints a forced sign and three decimals, like -1.255) so the veto always shows its evidence. If instead the score sits between the threshold and zero — a weak anomaly like your real hosts at -0.000 and -0.022 — the reason records that it was seen and deliberately tolerated: AI flagged but ignored (score within tolerance). Nothing is ever swallowed silently again.

### 5.9 Verdict and audit row (lines 158-173)

```python
    if is_attack:
        status = "Blocked"
        mac = offender_mac
        print(f"  [ALERT] IP: {ip:15s} | OFFENDER MAC: {mac} | score={decision_score:+.3f} | {reason}")
    else:
        status = "Trusted"
        mac = trusted_mac if trusted_mac else macs_for_ip[0]
        print(f"  [OK]    IP: {ip:15s} | MAC: {mac} | score={decision_score:+.3f} | {reason}")
    cursor.execute('''
        INSERT INTO devices (scan_id, ip_address, mac_address, status, reason, decision_score, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (scan_id, ip, mac, status, reason, decision_score, datetime.datetime.now().isoformat()))

conn.commit()
```

The ladder's output becomes the verdict. Blocked IPs print an [ALERT] line carrying the offender's MAC, the margin and the reason; trusted IPs print [OK] with the MAC they are known by — the trusted MAC when the vote granted one, otherwise the first-seen claimant (the only voice in a quiet log). The f-string formats repeat the techniques from the baseline print: {ip:15s} pads, {decision_score:+.3f} forces the sign. These lines are what your Kali screenshot captured.

Every verdict — trusted or blocked — then lands in the database through a parameterized INSERT. The question marks are placeholders filled from the tuple in the second argument, and the database driver binds the values safely: the values can never be misread as SQL code (this is the standard defense against SQL injection) and types are handled for you. The reason column is worth a remark: storing the human-readable justification next to the score turns the database into a self-documenting audit trail. The loop ends with conn.commit() after the last IP — one transaction covering the whole scan, so the scan appears in the database atomically: all rows together or none, even if power dies mid-write.

### 5.10 Enforcing the bans and closing the case (lines 176-193)

```python
    print("\n--- Enforcing Decisions ---")
    cursor.execute("SELECT DISTINCT mac_address FROM devices WHERE scan_id = ? AND status = 'Blocked'", (scan_id,))
    blocked = [r[0] for r in cursor.fetchall()]

    if not blocked:
        print("  Network is clean. No attacks found.")
    else:
        for mac in blocked:

            block_mac(mac)
            print(f"  [+] Ban enforced on MAC: {mac}")

    conn.close()
    print(f"\n--- Scan {scan_id} complete ---")

if __name__ == "__main__":
    run_smart_dai()
```

Enforcement begins by asking the database, not memory, for its own verdicts: SELECT DISTINCT mac_address ... WHERE scan_id = ? AND status = 'Blocked' pulls the unique offenders of this scan (DISTINCT matters because two different IPs can accuse the same MAC), again through a parameterized query. fetchall() returns the rows as a list of one-element tuples, and the list comprehension [r[0] for r in cursor.fetchall()] flattens it to a plain list of MAC strings. Note the design consequence: the historical verdicts live in smart_table.db, so an examiner (or you, next week) can reproduce the enforcement list from any past scan with one query.

The empty list prints the sentence your first screenshot made famous — Network is clean — but with fix #5 in place that sentence can now only be printed when the AI genuinely raised no vetoable alarm; in the old run it masked a live attack, in the fixed run the same attack produced [ALERT] and a ban. For each offender the loop calls block_mac (which itself prints whether it inserted or skipped an existing rule) and then announces Ban enforced. conn.close() releases the database file, the closing banner names the scan_id one last time, and the __main__ guard at the bottom gives the file its dual identity: importing smart_engine defines two functions and touches nothing; running it executes the whole courtroom.

## 6. One Attack, End to End: The 2026-11-30 Run

### 6.1 Before and after

The strongest slide of your defense is the pair of screenshots you already own: the same attack, the same machine, before and after fix #5. In the first run the engine trusted the forged mapping, printed the AI's -2.539 as ignored, and announced the network clean. In the second run — identical attack, identical machine — the veto fired at -1.255, the offender MAC was named, the iptables ban was enforced, and the verdict landed in SQLite.

**Table 4: Same attack, two engines — the complete before/after comparison**

| **Aspect** | **Original code (first run)** | **Fixed code (second run)** |
|---|---|---|
| Baseline for 192.168.75.2 | Fake MAC listed as trusted (vote won by silence) | Same listing — the vote is displayed as evidence, by design |
| Engine verdict line | [OK] score -2.539, AI flagged but ignored (trusted baseline) | [ALERT] OFFENDER MAC 00:11:22:33:44:55, score -1.255, AI vetoed trusted baseline |
| Enforcement | Network is clean. No attacks found. | Blocked MAC + Ban enforced via real iptables DROP rule |
| Weak anomalies | Silently swallowed, no score shown | Shown with their scores (-0.000, -0.022) and deliberately tolerated |
| Audit trail | Trusted row | Blocked row with reason and score, queryable in SQLite |

### 6.2 The packet's journey

Tell the story as a journey and you have rehearsed the whole system in ninety seconds. The attacker fires ten forged is-at replies: opcode 2, psrc 192.168.75.2 (the gateway's identity), hwsrc 00:11:22:33:44:55 (the lie), half a second apart. capture_arp.py logs each one as a row whose src fields are the lie itself. extract_features reduces those ten rows to one behaviour card: packets_sent 10, mac_count 1, packet_rate about 2.2 pps across the five-second burst, reply_ratio 1.0. The baseline votes: only one voice ever claimed 192.168.75.2 during the capture (the real gateway was silent — the victim VM had crashed and been replaced), so the vote trusts the liar; the screen shows the poisoned mapping, and that display is evidence, not verdict.

Then the expert examines the card. The scaler, using the frozen means from the clean training, standardizes the four numbers; the One-Class SVM measures the card's distance from the normal region and returns the margin -1.255 — outside the fence, far beyond anything a real host scored that day (worst case -0.022). The ladder walks: mac_count is not above 1, so the spoofing rung does not trigger; ten packets is not above fifty, so the flooding rung does not; but -1.255 is below the veto threshold -1.0, so the trust verdict is overturned, the offender is declared to be the trusted MAC itself, and the reason string records exactly what happened: AI vetoed trusted baseline (score -1.255). The verdict is inserted into SQLite with commit, the enforcement query finds the offender, block_mac inserts a real DROP rule into the INPUT chain, and the case file closes with the scan id. Five files, four numbers, one signed margin — and an attack that the original code waved through is now standing in front of a judge.

## 7. Defense Crib: Twenty Questions You Must Survive

Each answer below is sized for a twenty-second spoken reply. If any answer does not come out of your mouth naturally, go back to the chapter it cites — that is your revision list.

**Q1. Why a One-Class SVM and not a normal classifier?**

A classifier needs examples of both classes, and collecting labelled attacks for every possible network defeats the purpose of an appliance. The One-Class SVM learns a boundary around normal behaviour only, so E-DAI works on a network after a one-minute clean capture, with zero attack data. Unsupervised by design — that is the paper's contribution working, not a shortcut.

**Q2. Why exactly these four features?**

Each one moves when an attack moves. mac_count exposes spoofing (many voices, one IP), packets_sent and packet_rate expose flooding (volume and machine speed), reply_ratio exposes tool traffic (tools answer, hosts converse). They are computable from the ARP header alone, which keeps the system deployable anywhere.

**Q3. Why must features be scaled?**

The RBF kernel is a function of distance. Unscaled, packets_sent (up to ~30) would dominate packet_rate (under 3) purely because of its units. StandardScaler gives every column mean 0 and spread 1, so all four behaviours vote equally in the geometry.

**Q4. Why save the scaler together with the model?**

The fence lives in scaled space, so detection must scale live data with training's exact means and deviations. Re-learning them at detection time (fit_transform at inference) is data leakage and would move the fence. Both objects are pickled into one dict so they can never be separated.

**Q5. What exactly does decision_function return?**

The signed margin: positive inside the normal region, negative outside, magnitude as confidence. predict is just its sign. That signed number is what makes the veto possible — trust can be overturned in proportion to how anomalous the behaviour is.

**Q6. Why nu = 0.05?**

nu bounds the fraction of training points allowed outside the fence. Five percent gives the model slack against dirty training rows — in the 2026-11-30 run one polluted spoof row sat inside training and the model still flagged it at detection, precisely because of that slack.

**Q7. Why gamma = "scale"?**

Gamma sets the fence's flexibility. scale derives it from the data (one over features times variance) instead of a magic constant, which is scikit-learn's documented default and one less hand-tuned number to defend.

**Q8. Why 300 synthetic rows on top of 6 real ones?**

A one-minute capture yields too few rows to fit a boundary. The 300 jittered samples anchor the normal region (one voice per IP, honest rates, mixed requests and replies, seed 42 for reproducibility), while the real rows pull the fence toward this network's specifics.

**Q9. Why is the Dominance Ratio 3.0?**

It encodes the assumption that an IP's legitimate owner sends the majority of its traffic: legitimate MAC changes are rare, minority events, while spoofing produces sustained contention. Three-to-one separates a real owner from noise while failing under contention.

**Q10. Can the baseline be fooled?**

Yes — and admitting that is strength. If the real device is silent, the attacker is the only voice and wins the vote (our real run proved it). That is why the baseline never gets the final word: a strongly anomalous AI margin vetoes it (fix #5), and the screen shows both the vote and the veto.

**Q11. Why is the veto threshold exactly -1.0?**

Calibration. Real hosts scored between -0.022 and +0.155 across our captures; forged traffic scored -1.255 and -2.539. -1.0 divides the measured gap and stays an order of magnitude above the worst honest host. It is policy, but evidence-based policy, and the stored scores let us re-tune it later without re-attacking anything.

**Q12. Why block the MAC address, not the IP?**

An ARP attacker abandons IP addresses at will — the IP is the stolen thing. The network card's hardware address is the attacker's stable identity within the segment, so iptables matches --mac-source on the INPUT chain.

**Q13. Why -C before -I in iptables?**

Idempotency. -C checks whether the DROP rule already exists; only if absent do we -I insert it. Repeated scans then never stack duplicate rules, and the engine can be re-run safely at any time.

**Q14. Why SQLite and not a text log?**

The audit trail must be queryable: per scan, per verdict, per score. Storing decision_score as a REAL column means thresholds and rules can be re-evaluated against history without re-running a single attack — the database is the experiment record.

**Q15. Why does the engine call extract_features instead of reading features.csv?**

features.csv is a human-readable audit artefact. The engine imports the same function, so training and detection compute features with literally the same code — one definition, zero drift. Two programs reading a shared intermediate file would be a weaker contract.

**Q16. What is the system's weakest point? (They will ask this.)**

A slow, patient spoof: few packets, low rate, single MAC — statistically shy of every threshold by construction. Our answer is layered: training hygiene keeps the fence honest (fixes #7 and #8), the veto catches strong anomalies, and the documented future work is an active probe of the suspect IP plus cross-checking the OS ARP cache. A system that names its residual risk is trusted more than one that claims perfection.

**Q17. Why does the capture file append forever?**

It supports the workflow: train once on a clean window, keep capturing through the attack, and let the engine re-read the same file live. The pollution risk is neutralized at training time by the mac_count and rate filters, and the demo workflow deletes the CSV before a clean capture.

**Q18. Why sudo everywhere?**

Capturing packets requires raw-socket privileges (scapy/libpcap), and inserting firewall rules requires root. Both are privilege requirements of the operating system, not of Python.

**Q19. What did the crashed Ubuntu VM teach you?**

Two lessons, both now in the README: attacks on this stack have real physical impact, and firewall experiments belong on host-only networks — a bridged iptables test once locked the Windows host and corrupted the VM's disk chain (the VMware CID mismatch). We replaced the victim with a fresh machine and re-baselined from scratch.

**Q20. What breaks if you copy model.pkl to another machine?**

Pickle carries the training scikit-learn's object layout, so a version mismatch raises TypeError on load — we hit it between Windows and Kali, which is why lesson one is always retrain on the target machine. Training takes seconds because the synthetic augmentation keeps the data requirements tiny.

## 8. Final Checklist Before You Present

- Fresh clean capture: delete data/arp_log.csv, capture about one minute with the attacker off, and confirm train_ai.py prints Removed (attack): 0 with visible removed list empty.
- Retrain on the target machine (lesson 1) and confirm ai/model.pkl was just created.
- Clean the firewall with sudo iptables -F before the demo so no stale DROP rule locks a device.
- Run the attack, then the engine; verify the [ALERT] line shows the veto reason with its score, and the ban is enforced.
- Query the audit trail: sqlite3 smart_table.db and show the Blocked row with its decision_score.
- Know your three calibration numbers aloud: real hosts above -0.06, the spoof at -1.255/-2.539, the veto at -1.0.
- Know the ladder order: spoofing rung, flooding rung, veto rung, tolerate weak anomalies with a printed score.
- Be ready to name the residual risk (a slow, statistically quiet spoof) and the layered answer to it.
- Rehearse the packet's journey from Chapter 6 until it fits in ninety seconds.
- Keep FIXES.md open in a second window: every fix is a story of a weakness you found yourself.