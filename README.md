# 🦀 Rust Packet Sniffer 🦀

A simple, interactive TCP packet sniffer written in Rust. This tool lists all available network devices, asks you to choose one, and then prints the "5-tuple" (Source/Destination IP & Port) for all captured TCP packets on that device.

This project is the first step in building a network intrusion detection system (NIDS). The data captured here is the "feature" data that can be used to train an AI model.

![Rust](https://img.shields.io/badge/rust-%23000000.svg?style=for-the-badge&logo=rust&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Windows](https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![macOS](https://img.shields.io/badge/mac%20os-000000?style=for-the-badge&logo=macos&logoColor=F0F0F0)

---

## 🚀 Features

* **List Devices:** Automatically lists all available network interfaces.
* **Interactive:** A simple, numbered menu to select the device you want to sniff.
* **Deep Parsing:** Parses packet layers from Ethernet (L2) -> IPv4 (L3) -> TCP (L4).
* **Clear Output:** Prints the Source IP, Source Port, Destination IP, and Destination Port.
* **Safe & Secure:** Explains how to run **without `sudo`** using Linux Capabilities.

---

## 🛠️ Prerequisites

You must have the Rust toolchain (Rust, Cargo) installed. You can get it from [rustup.rs](https://rustup.rs/).

You also need the `pcap` development library for your OS.

* **On Ubuntu/Debian:**
    ```bash
    sudo apt-get install libpcap-dev
    ```

* **On Fedora/RHEL:**
    ```bash
    sudo dnf install libpcap-devel
    ```

* **On Windows:**
    Download and install [Npcap](https://npcap.com/#download). Make sure to check **"Install Npcap in WinPcap API-compatible Mode"** during installation.

---

## 📦 How to Build

1.  Clone this repository (or just use the `src/main.rs` and `Cargo.toml` files).

2.  From inside the project directory, run the `cargo build` command:

    ```bash
    cargo build
    ```

    This will create an executable file at `./target/debug/packet-sniffer-p3` (or whatever your project name is).

---

## 🏃 How to Run (The "No More `sudo`" Method)

By default, you would need `sudo` to run this. This is bad for security. The **correct, professional way** is to give the executable file special **Linux Capabilities**.



You only need to do this **one time** after you build.

1.  **Set Capabilities:**
    Run this command to give your compiled program the *specific* permissions it needs to list devices (`cap_net_admin`) and capture packets (`cap_net_raw`).

    ```bash
    # Make sure to replace 'packet-sniffer-p3' if your project has a different name
    sudo setcap cap_net_raw,cap_net_admin=eip ./target/debug/packet-sniffer-p3
    ```

2.  **Run the Program (As a Normal User):**
    Now, you can run your sniffer **without `sudo`**!

    ```bash
    ./target/debug/packet-sniffer-p3
    ```

### Example Session

When you run it, you'll first see the interactive prompt:

```text
Available devices:
1. eth0 (Ethernet Interface)
2. lo (Loopback)
3. wlan0 (Wi-Fi Adapter)

Please select a device (e.g., 1):

After you type 3 (or your device's number) and press Enter, the sniffer will start:


Sniffing on device: wlan0
Starting capture loop. Press Ctrl+C to stop.
TCP Packet: 192.168.1.10:443 -> 104.22.5.120:54123
TCP Packet: 104.22.5.120:54123 -> 192.168.1.10:443
TCP Packet: 192.168.1.10:443 -> 104.22.5.120:54123
...
```