#!/usr/bin/env python3
import asyncio
import struct
from bleak import BleakScanner
import yaml
import requests
import os
import json
import sys
import time

# -------------------------
# SIG URLs
# -------------------------
SIG_URLS = {
    "companies":       "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/company_identifiers/company_identifiers.yaml",
    "services":        "https://bitbucket.org/bluetooth-SIG/public/raw/main/assigned_numbers/uuids/member_uuids.yaml",
}
SIG_FILES = {k: f"{k}.yaml" for k in SIG_URLS.keys()}

# -------------------------
# Resource Management
# -------------------------
def download_resources():
    print("?? Checking SIG databases...")
    for k, url in SIG_URLS.items():
        fname = SIG_FILES[k]
        if not os.path.exists(fname):
            print(f"   Downloading {fname}...")
            try:
                r = requests.get(url, timeout=5)
                r.raise_for_status()
                with open(fname, "wb") as f:
                    f.write(r.content)
            except Exception as e:
                print(f"   ?? Warning: Could not download {fname}. Using raw hex only.")

def load_yaml_safe(fname):
    if not os.path.exists(fname): return {}
    try:
        with open(fname, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except:
        return {}

# Load Data
download_resources()
raw_companies = load_yaml_safe(SIG_FILES["companies"]).get("company_identifiers", [])
companies = {}
for entry in raw_companies:
    try:
        val = entry.get("value")
        cid = int(val, 16) if isinstance(val, str) and val.startswith("0x") else int(val)
        companies[cid] = entry.get("name", "Unknown")
    except: pass

raw_services = load_yaml_safe(SIG_FILES["services"]).get("uuids", [])
services = {}
for entry in raw_services:
    try:
        uuid_val = entry.get("uuid")
        uuid = f"{uuid_val:04X}" if isinstance(uuid_val, int) else str(uuid_val).upper()
        services[uuid] = entry.get("name", "Unknown Service")
    except: pass

def get_company_name(cid):
    return companies.get(cid, f"Unknown (0x{cid:04X})")

def get_service_name(uuid: str):
    u = str(uuid).upper()
    if u in services: return services[u]
    # Standard Short UUID logic
    if len(u) == 36 and u.endswith("-0000-1000-8000-00805F9B34FB"):
        short = u[4:8]
        if short in services: return services[short]
    return "Unknown Service"

# -------------------------
# Serialization Helpers
# -------------------------
def format_bytes(b: bytes) -> str:
    return " ".join(f"{x:02X}" for x in b)

def serialize_for_json(obj):
    if isinstance(obj, bytes): return format_bytes(obj)
    elif isinstance(obj, bytearray): return format_bytes(obj)
    elif isinstance(obj, dict): return {k: serialize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, list): return [serialize_for_json(item) for item in obj]
    return obj

# -------------------------
# Decoders
# -------------------------
class AdvancedDecoder:
    @staticmethod
    def decode_ibeacon(data: bytes):
        if len(data) >= 23 and data[0]==0x02 and data[1]==0x15:
            uuid_bytes = data[2:18]
            major = int.from_bytes(data[18:20], "big")
            minor = int.from_bytes(data[20:22], "big")
            tx = struct.unpack("b", data[22:23])[0]
            uuid_fmt = f"{uuid_bytes.hex()[:8]}-{uuid_bytes.hex()[8:12]}-{uuid_bytes.hex()[12:16]}-{uuid_bytes.hex()[16:20]}-{uuid_bytes.hex()[20:]}"
            return {"type": "iBeacon", "uuid": uuid_fmt, "major": major, "minor": minor, "tx_power": tx}
        return None

    @staticmethod
    def decode_eddystone(data: bytes):
        if len(data) < 1: return None
        frame_type = data[0]
        if frame_type == 0x10 and len(data) > 2:
            tx = struct.unpack("b", data[1:2])[0]
            url_scheme = data[2]
            url_bytes = data[3:]
            schemes = {0: "http://www.", 1: "https://www.", 2: "http://", 3: "https://"}
            prefix = schemes.get(url_scheme, "")
            decoded_url = prefix + ''.join([chr(b) if 32<=b<127 else '.' for b in url_bytes])
            return {"type": "Eddystone-URL", "tx_power": tx, "url": decoded_url}
        if frame_type == 0x00: # UID
             return {"type": "Eddystone-UID", "raw": format_bytes(data)}
        return {"type": "Eddystone-Unknown", "frame": frame_type}

# -------------------------
# Scanner Logic
# -------------------------
async def scan_ble(duration=300):
    print(f"\n?? STARTING ACTIVE SCAN ({duration}s)...")
    print("   (Active Mode requests Scan Response packets for more data)\n")
    
    # We will aggregate devices here by MAC address
    # This prevents the log from exploding with duplicates and builds a full picture
    devices_db = {} 

    def callback(device, adv):
        mac = device.address
        
        # Initialize if new
        if mac not in devices_db:
            devices_db[mac] = {
                "mac": mac,
                "first_seen": time.time(),
                "last_seen": time.time(),
                "rssi_history": [],
                "names_seen": set(),
                "manufacturer_data": {},
                "service_data": {},
                "service_uuids": set(),
                "tx_power": None,
                "platform_data": serialize_for_json(adv.platform_data) if hasattr(adv, 'platform_data') else None
            }
            print(f"? New Device: {mac} | RSSI: {adv.rssi}")

        # Update Record
        rec = devices_db[mac]
        rec["last_seen"] = time.time()
        rec["rssi_history"].append(adv.rssi)
        if len(rec["rssi_history"]) > 50: rec["rssi_history"].pop(0) # Keep last 50
        
        # Merge Names (Prefer non-empty)
        if adv.local_name:
            rec["names_seen"].add(adv.local_name)
            print(f"   ?? Name found for {mac}: {adv.local_name}")

        if adv.tx_power is not None:
            rec["tx_power"] = adv.tx_power

        # Merge Services
        for u in adv.service_uuids:
            rec["service_uuids"].add(u)

        # Merge Manufacturer Data
        for cid, data in adv.manufacturer_data.items():
            # We overwrite with latest data, but you could store history
            rec["manufacturer_data"][cid] = data

        # Merge Service Data
        for uuid, data in adv.service_data.items():
            rec["service_data"][uuid] = data

    # FIXED: scanning_mode="active" is crucial for "Maximum" info
    scanner = BleakScanner(callback, scanning_mode="active")

    try:
        await scanner.start()
        # Progress bar logic
        for i in range(duration):
            sys.stdout.write(f"\r? Scanning... {i+1}/{duration}s | Unique Devices: {len(devices_db)}")
            sys.stdout.flush()
            await asyncio.sleep(1)
        print("\n")
    except KeyboardInterrupt:
        print("\n?? Stopped by user.")
    except Exception as e:
        print(f"\n? Error: {e}")
        # Fallback for systems that don't support Active mode (rare)
        if "scanning_mode" in str(e):
             print("?? Active scanning not supported, retrying in passive mode...")
             scanner = BleakScanner(callback)
             await scanner.start()
             await asyncio.sleep(duration)
    finally:
        await scanner.stop()

    # -------------------------
    # Post-Processing & Save
    # -------------------------
    print("?? Processing data...")
    final_output = []
    
    for mac, data in devices_db.items():
        # Clean up sets for JSON
        entry = {
            "mac": data["mac"],
            "names": list(data["names_seen"]),
            "best_name":  next(iter(data["names_seen"])) if data["names_seen"] else "Unknown",
            "rssi_avg": sum(data["rssi_history"]) / len(data["rssi_history"]),
            "rssi_min": min(data["rssi_history"]),
            "rssi_max": max(data["rssi_history"]),
            "tx_power": data["tx_power"],
            "services": [],
            "manufacturer_info": []
        }

        # Resolve Services
        for u in data["service_uuids"]:
            entry["services"].append({
                "uuid": u,
                "name": get_service_name(u)
            })

        # Resolve Manufacturer Data
        for cid, bdata in data["manufacturer_data"].items():
            man_entry = {
                "id": f"0x{cid:04X}",
                "name": get_company_name(cid),
                "hex": format_bytes(bdata),
                "decoded": None
            }
            # Try decoders
            if cid == 0x004C: # Apple
                man_entry["decoded"] = AdvancedDecoder.decode_ibeacon(bdata)
            elif cid == 0xFEAA: # Google
                man_entry["decoded"] = AdvancedDecoder.decode_eddystone(bdata)
            
            entry["manufacturer_info"].append(man_entry)
        
        final_output.append(entry)

    # Sort by RSSI (closest first)
    final_output.sort(key=lambda x: x["rssi_avg"], reverse=True)

    filename = "ble_scan_max_search_for_cars_5.json"
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(final_output, f, indent=2, ensure_ascii=False)

    print(f"? Scan Complete. Found {len(final_output)} unique devices.")
    print(f"?? Full report saved to: {filename}")
    
    # Print a quick summary table
    print(f"\n{'MAC Address':<20} | {'RSSI':<6} | {'Company / Vendor':<25} | {'Device Name'}")
    print("-" * 80)
    for dev in final_output[:15]: # Show top 15
        company = "N/A"
        if dev["manufacturer_info"]:
            company = dev["manufacturer_info"][0]["name"][:25]
        name = dev["best_name"]
        print(f"{dev['mac']:<20} | {dev['rssi_avg']:.0f}dB | {company:<25} | {name}")
    if len(final_output) > 15:
        print(f"... and {len(final_output)-15} more.")

if __name__ == "__main__":
    dur = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    asyncio.run(scan_ble(dur))