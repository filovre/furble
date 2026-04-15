#!/usr/bin/env python3
"""
Nikon BLE Remote Control for Linux

A Python/Bleak implementation of the Nikon BLE remote shutter protocol,
ported from furble's ESP32 C++ implementation.

Supports Nikon cameras that use the ML-L7 wireless remote controller protocol
(e.g., COOLPIX B600, P1100, Z6 III, etc.).

Usage:
    # Scan for Nikon cameras
    python3 nikon_ble_remote.py scan

    # Pair with a camera (put camera in "Connection to remote" mode first)
    python3 nikon_ble_remote.py pair

    # Connect to a saved camera and enter interactive control
    python3 nikon_ble_remote.py connect

Requirements:
    pip install bleak

References:
    Protocol reverse-engineered from furble project:
    https://github.com/gkoh/furble
"""

import argparse
import asyncio
import json
import os
import struct
import sys
import time
from pathlib import Path

try:
    from bleak import BleakClient, BleakScanner
    from bleak.backends.characteristic import BleakGATTCharacteristic
except ImportError:
    print("Error: 'bleak' library is required.")
    print("Install it with: pip install bleak")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Nikon BLE Protocol Constants (from furble/Nikon.h and Nikon.cpp)
# ---------------------------------------------------------------------------

# Nikon BLE service UUID
SERVICE_UUID = "0000de00-3dd4-4255-8d62-6dc7b9bd5561"

# Remote mode characteristic UUIDs
REMOTE_PAIR_CHR_UUID = "00002087-3dd4-4255-8d62-6dc7b9bd5561"
REMOTE_SHUTTER_CHR_UUID = "00002083-3dd4-4255-8d62-6dc7b9bd5561"
REMOTE_IND1_CHR_UUID = "00002084-3dd4-4255-8d62-6dc7b9bd5561"

# Nikon company ID in manufacturer data
COMPANY_ID = 0x0399

# Control modes
MODE_SHUTTER = 0x02
MODE_VIDEO = 0x03

# Control commands
CMD_PRESS = 0x02
CMD_RELEASE = 0x00

# Saved cameras config file
CONFIG_DIR = Path.home() / ".config" / "nikon-ble-remote"
CONFIG_FILE = CONFIG_DIR / "cameras.json"


# ---------------------------------------------------------------------------
# Pairing message structure
# ---------------------------------------------------------------------------
# The pairing message is 17 bytes:
#   1 byte  : stage
#   8 bytes : timestamp (uint64, little-endian)
#   4 bytes : device ID (uint32, little-endian)
#   4 bytes : nonce (uint32, little-endian)
# Total: 17 bytes
MSG_FORMAT = "<BQII"
MSG_SIZE = struct.calcsize(MSG_FORMAT)


def build_pairing_msg(stage: int, timestamp: int, device_id: int, nonce: int) -> bytes:
    """Build a 17-byte pairing message."""
    return struct.pack(MSG_FORMAT, stage, timestamp, device_id, nonce)


def parse_pairing_msg(data: bytes) -> dict:
    """Parse a 17-byte pairing message."""
    if len(data) < MSG_SIZE:
        return None
    stage, timestamp, device_id, nonce = struct.unpack(MSG_FORMAT, data[:MSG_SIZE])
    return {
        "stage": stage,
        "timestamp": timestamp,
        "device_id": device_id,
        "nonce": nonce,
    }


# ---------------------------------------------------------------------------
# Camera config persistence
# ---------------------------------------------------------------------------

def load_cameras() -> list:
    """Load saved cameras from config file."""
    if not CONFIG_FILE.exists():
        return []
    try:
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return []


def save_camera(name: str, address: str, device_id: int, nonce: int):
    """Save a paired camera to the config file."""
    cameras = load_cameras()

    # Update existing or add new
    for cam in cameras:
        if cam["address"] == address:
            cam["name"] = name
            cam["device_id"] = device_id
            cam["nonce"] = nonce
            break
    else:
        cameras.append({
            "name": name,
            "address": address,
            "device_id": device_id,
            "nonce": nonce,
        })

    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cameras, f, indent=2)


# ---------------------------------------------------------------------------
# BLE Scanning
# ---------------------------------------------------------------------------

async def scan_for_nikons(timeout: float = 10.0) -> list:
    """Scan for Nikon cameras advertising the Nikon BLE service UUID.

    During remote pairing mode, Nikon cameras advertise the service UUID
    without manufacturer data.
    """
    print(f"Scanning for Nikon cameras ({timeout}s)...")
    print("Make sure your camera is in 'Connection to remote' pairing mode.\n")

    found = []

    def detection_callback(device, advertising_data):
        service_uuids = advertising_data.service_uuids or []
        # Check if this device advertises the Nikon service UUID
        if SERVICE_UUID.lower() in [u.lower() for u in service_uuids]:
            if device.address not in [d.address for d in found]:
                name = device.name or "Unknown Nikon"
                print(f"  Found: {name} [{device.address}] RSSI={advertising_data.rssi}dB")
                found.append(device)

    scanner = BleakScanner(detection_callback=detection_callback)
    await scanner.start()
    await asyncio.sleep(timeout)
    await scanner.stop()

    if not found:
        print("No Nikon cameras found.")
        print("Tips:")
        print("  - Make sure Bluetooth is enabled on your computer")
        print("  - Put the camera in 'Connection to remote' mode")
        print("  - Try moving closer to the camera")
    else:
        print(f"\nFound {len(found)} camera(s).")

    return found


# ---------------------------------------------------------------------------
# Remote Pairing Protocol
# ---------------------------------------------------------------------------

async def pair_with_camera(device) -> bool:
    """Perform the Nikon Remote pairing handshake.

    The Remote pairing protocol is a 4-stage handshake:
    1. We send stage 1 message (with our timestamp + device ID)
    2. Camera responds with stage 2 (all zeros for Remote mode)
    3. We send stage 3 message (all zeros)
    4. Camera responds with stage 4 (contains camera serial)

    After successful handshake, we send stage 5 confirmation.
    """
    print(f"\nPairing with {device.name or device.address}...")

    # Generate random identifiers (mimic ESP32 behavior)
    timestamp = 0x0100000000000000  # Remote timestamp is always 0x01 (big-endian stored as LE)
    raw_id = int.from_bytes(os.urandom(4), "little")
    # Remote mode device ID always starts with 0x01 (big-endian)
    device_id = (raw_id & 0x00FFFFFF) | 0x01000000
    device_id = struct.unpack(">I", struct.pack("<I", device_id))[0]
    # Actually, looking more carefully at the C++ code:
    # m_ID.device &= __builtin_bswap32(0x00ffffff) => mask with 0xffffff00 in LE
    # m_ID.device |= __builtin_bswap32(0x01000000) => OR with 0x00000001 in LE
    # So the raw little-endian bytes should have first byte = 0x01
    device_id = (int.from_bytes(os.urandom(4), "little") & 0xFFFFFF00) | 0x01
    nonce = int.from_bytes(os.urandom(4), "little")

    # Build the stage messages for Remote pairing
    # Stage 1: our timestamp + our ID
    stage1_msg = build_pairing_msg(0x01, timestamp, device_id, nonce)
    # Stage 3: all zeros (Remote mode)
    stage3_msg = build_pairing_msg(0x03, 0, 0, 0)
    # Stage 5: confirmation (all zeros)
    stage5_msg = build_pairing_msg(0x05, 0, 0, 0)

    pairing_response = asyncio.Queue()

    def on_pairing_indication(characteristic: BleakGATTCharacteristic, data: bytearray):
        """Handle pairing indication from camera."""
        parsed = parse_pairing_msg(bytes(data))
        if parsed:
            print(f"  <- Camera stage {parsed['stage']}: ts=0x{parsed['timestamp']:016x} "
                  f"id=0x{parsed['device_id']:08x} nonce=0x{parsed['nonce']:08x}")
        pairing_response.put_nowait(bytes(data))

    def on_ind1(characteristic: BleakGATTCharacteristic, data: bytearray):
        """Handle indication 1 (status updates)."""
        print(f"  <- Indication: {data.hex()}")

    try:
        async with BleakClient(device.address, timeout=30.0) as client:
            print("  Connected!")

            # Discover services
            services = client.services
            service = services.get_service(SERVICE_UUID)
            if service is None:
                print("  Error: Nikon service not found!")
                return False

            # Check if Remote pairing characteristic exists
            pair_chr = service.get_characteristic(REMOTE_PAIR_CHR_UUID)
            if pair_chr is None:
                print("  Error: Remote pairing characteristic not found.")
                print("  This camera may only support Smart Device mode (not supported on Linux).")
                return False

            print("  Camera supports Remote mode - proceeding with pairing...")

            # Subscribe to indication on REMOTE_IND1
            ind1_chr = service.get_characteristic(REMOTE_IND1_CHR_UUID)
            if ind1_chr:
                await client.start_notify(ind1_chr, on_ind1)
                print("  Subscribed to status indications.")

            # Subscribe to pairing indications
            await client.start_notify(pair_chr, on_pairing_indication)
            print("  Subscribed to pairing indications.")

            # Stage 1 -> 2: Send our identity
            print(f"\n  -> Sending stage 1: ts=0x{timestamp:016x} "
                  f"id=0x{device_id:08x} nonce=0x{nonce:08x}")
            await client.write_gatt_char(pair_chr, stage1_msg, response=True)

            # Wait for stage 2 response
            try:
                resp_data = await asyncio.wait_for(pairing_response.get(), timeout=10.0)
                resp = parse_pairing_msg(resp_data)
                if resp is None or resp["stage"] != 0x02:
                    print("  Error: Unexpected response at stage 2!")
                    return False
                # Remote mode: stage 2 should be all zeros
                print("  Stage 2 OK.")
            except asyncio.TimeoutError:
                print("  Error: Timeout waiting for stage 2 response.")
                return False

            # Stage 3 -> 4: Send confirmation
            print("  -> Sending stage 3")
            await client.write_gatt_char(pair_chr, stage3_msg, response=True)

            # Wait for stage 4 response (contains camera serial)
            try:
                resp_data = await asyncio.wait_for(pairing_response.get(), timeout=10.0)
                resp = parse_pairing_msg(resp_data)
                if resp is None or resp["stage"] != 0x04:
                    print("  Error: Unexpected response at stage 4!")
                    return False
                # Extract serial from the id/serial union
                serial_bytes = resp_data[9:17]  # 8 bytes after stage(1) + timestamp(8)
                serial = serial_bytes.decode("ascii", errors="replace").rstrip("\x00")
                print(f"  Stage 4 OK. Camera serial: {serial}")
            except asyncio.TimeoutError:
                print("  Error: Timeout waiting for stage 4 response.")
                return False

            # Stage 5: Final confirmation
            print("  -> Sending stage 5 (confirmation)")
            await client.write_gatt_char(pair_chr, stage5_msg, response=True)

            print("\n  Pairing successful!")

            # Save camera info
            cam_name = device.name or f"Nikon [{device.address}]"
            save_camera(cam_name, device.address, device_id, nonce)
            print(f"  Camera saved to {CONFIG_FILE}")

            return True

    except Exception as e:
        print(f"  Error during pairing: {e}")
        return False


# ---------------------------------------------------------------------------
# Remote Control (connect to saved camera)
# ---------------------------------------------------------------------------

async def connect_and_control(camera_info: dict):
    """Connect to a previously paired camera and provide interactive control.

    For reconnection, the camera advertises with manufacturer data containing
    the company ID and our device ID. We scan for this, then connect.
    """
    address = camera_info["address"]
    device_id = camera_info["device_id"]
    nonce = camera_info["nonce"]
    name = camera_info["name"]

    print(f"\nConnecting to {name} [{address}]...")
    print("Put the camera in 'Connection to remote' mode and wait...\n")

    # For reconnection, we need to scan for the camera advertising with our device ID
    # in its manufacturer data. But we can also try direct connection.
    # Let's scan first to find the camera.

    target_device = None

    def detection_callback(device, advertising_data):
        nonlocal target_device
        if target_device is not None:
            return

        service_uuids = advertising_data.service_uuids or []
        if SERVICE_UUID.lower() not in [u.lower() for u in service_uuids]:
            return

        # Check manufacturer data for our device ID
        mfr_data = advertising_data.manufacturer_data
        if mfr_data:
            for company_id, data in mfr_data.items():
                if company_id == COMPANY_ID:
                    if len(data) >= 5:
                        found_device_id = struct.unpack_from("<I", data, 0)[0]
                        if found_device_id == device_id:
                            print(f"  Found saved camera: {device.name or address} "
                                  f"RSSI={advertising_data.rssi}dB")
                            target_device = device
                            return

        # Also match by address if no manufacturer data (first-time reconnect)
        if device.address.lower() == address.lower():
            print(f"  Found camera by address: {device.name or address}")
            target_device = device

    print("Scanning for camera (up to 60s)...")
    scanner = BleakScanner(detection_callback=detection_callback)
    await scanner.start()

    for i in range(60):
        if target_device is not None:
            break
        await asyncio.sleep(1)
        if (i + 1) % 10 == 0:
            print(f"  Still scanning... ({i + 1}s)")

    await scanner.stop()

    if target_device is None:
        print("  Camera not found. Make sure it's in remote connection mode.")
        return

    # Generate fresh timestamp for this session
    timestamp = 0x0100000000000000  # Remote mode timestamp

    # Build pairing messages
    stage1_msg = build_pairing_msg(0x01, timestamp, device_id, nonce)
    stage3_msg = build_pairing_msg(0x03, 0, 0, 0)
    stage5_msg = build_pairing_msg(0x05, 0, 0, 0)

    pairing_response = asyncio.Queue()

    def on_pairing_indication(characteristic: BleakGATTCharacteristic, data: bytearray):
        pairing_response.put_nowait(bytes(data))

    def on_ind1(characteristic: BleakGATTCharacteristic, data: bytearray):
        pass  # Status updates, silently consume

    try:
        async with BleakClient(target_device.address, timeout=30.0) as client:
            print("  Connected!")

            services = client.services
            service = services.get_service(SERVICE_UUID)
            if service is None:
                print("  Error: Nikon service not found!")
                return

            pair_chr = service.get_characteristic(REMOTE_PAIR_CHR_UUID)
            if pair_chr is None:
                print("  Error: Remote pairing characteristic not found.")
                return

            shutter_chr = service.get_characteristic(REMOTE_SHUTTER_CHR_UUID)
            if shutter_chr is None:
                print("  Error: Shutter characteristic not found.")
                return

            # Subscribe to indications
            ind1_chr = service.get_characteristic(REMOTE_IND1_CHR_UUID)
            if ind1_chr:
                await client.start_notify(ind1_chr, on_ind1)

            await client.start_notify(pair_chr, on_pairing_indication)

            # Perform re-pairing handshake
            print("  Performing handshake...")
            await client.write_gatt_char(pair_chr, stage1_msg, response=True)

            try:
                resp_data = await asyncio.wait_for(pairing_response.get(), timeout=10.0)
                resp = parse_pairing_msg(resp_data)
                if resp is None or resp["stage"] != 0x02:
                    print("  Error: Handshake failed at stage 2.")
                    return
            except asyncio.TimeoutError:
                print("  Error: Timeout at stage 2.")
                return

            await client.write_gatt_char(pair_chr, stage3_msg, response=True)

            try:
                resp_data = await asyncio.wait_for(pairing_response.get(), timeout=10.0)
                resp = parse_pairing_msg(resp_data)
                if resp is None or resp["stage"] != 0x04:
                    print("  Error: Handshake failed at stage 4.")
                    return
            except asyncio.TimeoutError:
                print("  Error: Timeout at stage 4.")
                return

            await client.write_gatt_char(pair_chr, stage5_msg, response=True)
            print("  Handshake complete!\n")

            # Interactive control loop
            print("=" * 50)
            print("  Nikon Remote Control")
            print("=" * 50)
            print()
            print("Commands:")
            print("  [Enter]  - Take a photo (shutter press + release)")
            print("  s        - Shutter press (hold)")
            print("  r        - Shutter release")
            print("  v        - Start/stop video recording")
            print("  q        - Quit")
            print()

            video_recording = False

            while True:
                try:
                    cmd = await asyncio.get_event_loop().run_in_executor(
                        None, lambda: input("nikon> ").strip().lower()
                    )
                except EOFError:
                    break

                if not client.is_connected:
                    print("  Camera disconnected!")
                    break

                if cmd == "q":
                    print("  Disconnecting...")
                    break
                elif cmd == "" or cmd == "p":
                    # Take a photo: press then release
                    shutter_press = bytes([MODE_SHUTTER, CMD_PRESS])
                    shutter_release = bytes([MODE_SHUTTER, CMD_RELEASE])
                    await client.write_gatt_char(shutter_chr, shutter_press, response=True)
                    await asyncio.sleep(0.1)
                    await client.write_gatt_char(shutter_chr, shutter_release, response=True)
                    print("  Shutter fired!")
                elif cmd == "s":
                    # Shutter press (bulb mode - hold open)
                    shutter_press = bytes([MODE_SHUTTER, CMD_PRESS])
                    await client.write_gatt_char(shutter_chr, shutter_press, response=True)
                    print("  Shutter pressed (holding)...")
                elif cmd == "r":
                    # Shutter release
                    shutter_release = bytes([MODE_SHUTTER, CMD_RELEASE])
                    await client.write_gatt_char(shutter_chr, shutter_release, response=True)
                    print("  Shutter released.")
                elif cmd == "v":
                    # Toggle video recording
                    if not video_recording:
                        video_press = bytes([MODE_VIDEO, CMD_PRESS])
                        await client.write_gatt_char(shutter_chr, video_press, response=True)
                        await asyncio.sleep(0.1)
                        video_release = bytes([MODE_VIDEO, CMD_RELEASE])
                        await client.write_gatt_char(shutter_chr, video_release, response=True)
                        video_recording = True
                        print("  Video recording started!")
                    else:
                        video_press = bytes([MODE_VIDEO, CMD_PRESS])
                        await client.write_gatt_char(shutter_chr, video_press, response=True)
                        await asyncio.sleep(0.1)
                        video_release = bytes([MODE_VIDEO, CMD_RELEASE])
                        await client.write_gatt_char(shutter_chr, video_release, response=True)
                        video_recording = False
                        print("  Video recording stopped!")
                else:
                    print("  Unknown command. Use Enter/s/r/v/q")

    except Exception as e:
        print(f"  Error: {e}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Nikon BLE Remote Control for Linux",
        epilog="Protocol ported from furble (https://github.com/gkoh/furble)",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # scan
    scan_parser = subparsers.add_parser("scan", help="Scan for Nikon cameras")
    scan_parser.add_argument(
        "-t", "--timeout", type=float, default=10.0,
        help="Scan timeout in seconds (default: 10)",
    )

    # pair
    pair_parser = subparsers.add_parser(
        "pair", help="Pair with a Nikon camera (put camera in pairing mode first)",
    )
    pair_parser.add_argument(
        "-t", "--timeout", type=float, default=15.0,
        help="Scan timeout in seconds (default: 15)",
    )

    # connect
    connect_parser = subparsers.add_parser(
        "connect", help="Connect to a saved camera and control it",
    )
    connect_parser.add_argument(
        "-a", "--address", type=str, default=None,
        help="Camera BLE address (optional, selects from saved cameras)",
    )

    # list
    subparsers.add_parser("list", help="List saved cameras")

    # delete
    delete_parser = subparsers.add_parser("delete", help="Delete a saved camera")
    delete_parser.add_argument(
        "-a", "--address", type=str, required=True,
        help="Camera BLE address to delete",
    )

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return

    if args.command == "scan":
        asyncio.run(cmd_scan(args))
    elif args.command == "pair":
        asyncio.run(cmd_pair(args))
    elif args.command == "connect":
        asyncio.run(cmd_connect(args))
    elif args.command == "list":
        cmd_list()
    elif args.command == "delete":
        cmd_delete(args)


async def cmd_scan(args):
    await scan_for_nikons(timeout=args.timeout)


async def cmd_pair(args):
    devices = await scan_for_nikons(timeout=args.timeout)
    if not devices:
        return

    if len(devices) == 1:
        choice = 0
    else:
        print("\nSelect a camera to pair with:")
        for i, dev in enumerate(devices):
            print(f"  [{i}] {dev.name or 'Unknown'} [{dev.address}]")
        try:
            choice = int(input("\nEnter number: ").strip())
            if choice < 0 or choice >= len(devices):
                print("Invalid selection.")
                return
        except (ValueError, EOFError):
            print("Invalid input.")
            return

    await pair_with_camera(devices[choice])


async def cmd_connect(args):
    cameras = load_cameras()
    if not cameras:
        print("No saved cameras. Use 'pair' command first.")
        return

    if args.address:
        camera = next(
            (c for c in cameras if c["address"].lower() == args.address.lower()),
            None,
        )
        if camera is None:
            print(f"Camera with address {args.address} not found in saved cameras.")
            return
    elif len(cameras) == 1:
        camera = cameras[0]
    else:
        print("Saved cameras:")
        for i, cam in enumerate(cameras):
            print(f"  [{i}] {cam['name']} [{cam['address']}]")
        try:
            choice = int(input("\nSelect camera: ").strip())
            if choice < 0 or choice >= len(cameras):
                print("Invalid selection.")
                return
            camera = cameras[choice]
        except (ValueError, EOFError):
            print("Invalid input.")
            return

    await connect_and_control(camera)


def cmd_list():
    cameras = load_cameras()
    if not cameras:
        print("No saved cameras.")
        return
    print("Saved cameras:")
    for cam in cameras:
        print(f"  {cam['name']} [{cam['address']}] "
              f"device_id=0x{cam['device_id']:08x}")


def cmd_delete(args):
    cameras = load_cameras()
    cameras = [c for c in cameras if c["address"].lower() != args.address.lower()]
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cameras, f, indent=2)
    print(f"Camera {args.address} deleted (if it existed).")


if __name__ == "__main__":
    main()
