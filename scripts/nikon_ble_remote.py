#!/usr/bin/env python3
"""
Nikon BLE Remote Control for Linux

A Python/Bleak implementation of the Nikon BLE remote protocol,
ported from furble's ESP32 C++ implementation.

Supports Nikon cameras that use the ML-L7 wireless remote controller protocol
(e.g., COOLPIX B600, P1100, Z6 III, etc.).

Features:
    - Shutter control (photo, bulb mode)
    - Video recording start/stop
    - Zoom in/out (experimental, for cameras like P1100)
    - Multi-selector navigation (up/down/left/right/ok)
    - Manual focus adjustment via multi-selector
    - Fn1/Fn2 function buttons (menu, playback)
    - BLE service discovery for protocol exploration

Usage:
    # Scan for Nikon cameras
    python3 nikon_ble_remote.py scan

    # Pair with a camera (put camera in "Connection to remote" mode first)
    python3 nikon_ble_remote.py pair

    # Connect to a saved camera and enter interactive control
    python3 nikon_ble_remote.py connect

    # Discover all BLE services/characteristics on a camera
    python3 nikon_ble_remote.py discover

Requirements:
    pip install bleak

References:
    Protocol reverse-engineered from furble project:
    https://github.com/gkoh/furble

Note on zoom/focus:
    The ML-L7 remote supports zoom (+/-) and multi-selector (for focus in
    manual focus mode) on cameras like the COOLPIX P1100. However, the exact
    BLE commands for these features are not yet fully documented. This script
    includes experimental support based on protocol analysis. Use the
    'discover' command to enumerate all BLE characteristics and help map
    the protocol on your specific camera.
"""

import argparse
import asyncio
import json
import os
import struct
import subprocess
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
REMOTE_W1_CHR_UUID = "00002082-3dd4-4255-8d62-6dc7b9bd5561"  # Writable, possibly for zoom/nav
REMOTE_R1_CHR_UUID = "00002080-3dd4-4255-8d62-6dc7b9bd5561"  # Readable status
REMOTE_R2_CHR_UUID = "00002086-3dd4-4255-8d62-6dc7b9bd5561"  # Readable status

# Nikon company ID in manufacturer data
COMPANY_ID = 0x0399

# Control modes (written to REMOTE_SHUTTER_CHR as [mode, command])
# These are from furble's Nikon.h:
MODE_SHUTTER = 0x02
MODE_VIDEO = 0x03

# Control commands
CMD_PRESS = 0x02
CMD_RELEASE = 0x00

# ---------------------------------------------------------------------------
# P1100 capability map (discovered from REMOTE_W1 / 0x2082 on real hardware)
# ---------------------------------------------------------------------------
# The W1 characteristic on P1100 returns a list of supported mode bytes:
#   02 02 03 03 0f 0f 11 11 12 12 13 13 14 14
#   28 28 29 29 20 20 21 21 00 00 ...
#
# Confirmed modes:
#   0x02 = Shutter (confirmed by furble)
#   0x03 = Video   (confirmed by furble)
#
# Discovered modes (need user testing with 'probe' to map functions):
#   0x0F = ? (unknown - try: probe 0x0f)
#   0x11 = ? (unknown - try: probe 0x11)
#   0x12 = ? (unknown - try: probe 0x12)
#   0x13 = ? (unknown - try: probe 0x13)
#   0x14 = ? (unknown - try: probe 0x14)
#   0x20 = ? (unknown - try: probe 0x20)
#   0x21 = ? (unknown - try: probe 0x21)
#   0x28 = ? (unknown - try: probe 0x28)
#   0x29 = ? (unknown - try: probe 0x29)
#
# Expected ML-L7 functions on P1100 (to be mapped):
#   zoom in (+), zoom out (-), nav up, nav down, nav left, nav right,
#   OK/apply, Fn1, Fn2, menu, playback
#
# Tentative mapping (UNVERIFIED - update after probing):
MODE_UNKNOWN_0F = 0x0F
MODE_UNKNOWN_11 = 0x11
MODE_UNKNOWN_12 = 0x12
MODE_UNKNOWN_13 = 0x13
MODE_UNKNOWN_14 = 0x14
MODE_UNKNOWN_20 = 0x20
MODE_UNKNOWN_21 = 0x21
MODE_UNKNOWN_28 = 0x28
MODE_UNKNOWN_29 = 0x29

# Aliases for interactive commands (will be updated once probing confirms)
# Reasonable guesses based on grouping:
#   0x11-0x14 (4 values) → likely nav up/down/left/right
#   0x20-0x21 (2 values) → likely zoom in/out
#   0x28-0x29 (2 values) → likely Fn1/Fn2
#   0x0F (1 value) → likely OK/apply
MODE_ZOOM_IN = 0x20    # Tentative: zoom tele (+)
MODE_ZOOM_OUT = 0x21   # Tentative: zoom wide (-)
MODE_NAV_UP = 0x11     # Tentative: multi-selector up
MODE_NAV_DOWN = 0x12   # Tentative: multi-selector down
MODE_NAV_LEFT = 0x13   # Tentative: multi-selector left
MODE_NAV_RIGHT = 0x14  # Tentative: multi-selector right
MODE_NAV_OK = 0x0F     # Tentative: OK/apply button
MODE_FN1 = 0x28        # Tentative: Fn1 button
MODE_FN2 = 0x29        # Tentative: Fn2 button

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
# BLE Bonding Helper
# ---------------------------------------------------------------------------

AGENT_PATH = "/nikon_ble_remote/agent"


async def _register_dbus_agent():
    """Register a BlueZ D-Bus agent that auto-accepts BLE pairing.

    Nikon cameras require an encrypted BLE link before accepting GATT writes.
    On ESP32, NimBLE handles this transparently. On Linux, we need to register
    a BlueZ agent with NoInputNoOutput capability so that "Just Works" pairing
    is used (no user interaction required).

    Returns a MessageBus instance (keep alive until pairing is done) or None.
    """
    try:
        from dbus_fast.aio import MessageBus
        from dbus_fast.service import ServiceInterface, method as dbus_method
        from dbus_fast import BusType
    except ImportError:
        return None

    class AutoAcceptAgent(ServiceInterface):
        """BlueZ Agent1 that auto-accepts all pairing requests."""

        def __init__(self):
            super().__init__("org.bluez.Agent1")

        @dbus_method()
        def Release(self) -> None:
            pass

        @dbus_method()
        def RequestConfirmation(self, device: "o", passkey: "u") -> None:
            # Auto-confirm numeric comparison
            pass

        @dbus_method()
        def RequestAuthorization(self, device: "o") -> None:
            pass

        @dbus_method()
        def AuthorizeService(self, device: "o", uuid: "s") -> None:
            pass

        @dbus_method()
        def Cancel(self) -> None:
            pass

    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        agent = AutoAcceptAgent()
        bus.export(AGENT_PATH, agent)

        introspection = await bus.introspect("org.bluez", "/org/bluez")
        proxy = bus.get_proxy_object("org.bluez", "/org/bluez", introspection)
        agent_mgr = proxy.get_interface("org.bluez.AgentManager1")

        await agent_mgr.call_register_agent(AGENT_PATH, "NoInputNoOutput")
        try:
            await agent_mgr.call_request_default_agent(AGENT_PATH)
        except Exception:
            pass  # May fail if another default agent exists; still OK

        return bus
    except Exception as e:
        print(f"  D-Bus agent registration failed: {e}")
        return None


async def _unregister_dbus_agent(bus):
    """Unregister our BlueZ agent and disconnect from D-Bus."""
    if bus is None:
        return
    try:
        introspection = await bus.introspect("org.bluez", "/org/bluez")
        proxy = bus.get_proxy_object("org.bluez", "/org/bluez", introspection)
        agent_mgr = proxy.get_interface("org.bluez.AgentManager1")
        await agent_mgr.call_unregister_agent(AGENT_PATH)
    except Exception:
        pass
    try:
        bus.disconnect()
    except Exception:
        pass


def _bluetoothctl_trust(address: str):
    """Use bluetoothctl to trust a device (fallback for bonding)."""
    try:
        subprocess.run(
            ["bluetoothctl", "trust", address],
            timeout=5,
            capture_output=True,
        )
    except Exception:
        pass


async def _ble_bond(client) -> object:
    """Establish BLE-level bonding with the connected device.

    Tries multiple strategies:
    1. Register a D-Bus auto-accept agent, then pair via Bleak
    2. Fall back to bluetoothctl trust if agent registration fails
    3. If all bonding attempts fail, still continue (some operations
       might work without bonding on certain firmware versions)

    Returns the D-Bus MessageBus (to keep the agent alive) or None.
    """
    address = client.address

    # Strategy 1: Register our own agent and pair
    print("  Setting up BLE bonding agent...")
    bus = await _register_dbus_agent()
    if bus is not None:
        print("  Auto-accept agent registered.")

    # Trust the device via bluetoothctl (helps with some BlueZ versions)
    _bluetoothctl_trust(address)

    # Attempt BLE pairing
    try:
        print("  Initiating BLE pairing...")
        result = await client.pair()
        if result:
            print("  BLE pairing successful!")
        else:
            print("  BLE pairing returned False, continuing anyway...")
    except Exception as e:
        err_str = str(e)
        if "AlreadyExists" in err_str or "Already" in err_str:
            print("  Device already paired (OK).")
        elif "AuthenticationFailed" in err_str:
            print(f"  BLE pairing failed: {e}")
            print("  Trying alternative: write without encryption...")
        else:
            print(f"  BLE pairing note: {e}")
            print("  Continuing anyway...")

    return bus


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

            # ---------------------------------------------------------------
            # BLE-level bonding (required by Nikon before GATT writes)
            # ---------------------------------------------------------------
            # Furble's Device.cpp configures NimBLE with:
            #   setSecurityAuth(bonding=true, mitm=true, sc=true)
            #   setSecurityIOCap(DISPLAY_YESNO)
            # The camera requires an encrypted link before accepting
            # writes to the pairing characteristic.
            # ---------------------------------------------------------------
            agent_bus = await _ble_bond(client)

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
            try:
                await client.write_gatt_char(pair_chr, stage1_msg, response=True)
            except Exception as write_err:
                print(f"  Write-with-response failed: {write_err}")
                print("  Retrying with write-without-response...")
                await client.write_gatt_char(pair_chr, stage1_msg, response=False)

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
# Helper functions for interactive control
# ---------------------------------------------------------------------------

async def _send_mode_cmd(client, shutter_chr, mode: int, label: str,
                         w1_chr=None):
    """Send a press+release command using the given mode byte.

    First tries the shutter characteristic (0x2083). If w1_chr is provided,
    also sends to the W1 characteristic (0x2082) as a fallback in case
    the command is handled there instead.
    """
    press = bytes([mode, CMD_PRESS])
    release = bytes([mode, CMD_RELEASE])
    try:
        await client.write_gatt_char(shutter_chr, press, response=True)
        await asyncio.sleep(0.1)
        await client.write_gatt_char(shutter_chr, release, response=True)
        print(f"  {label} (via 0x2083)")
    except Exception as e:
        print(f"  {label} failed on 0x2083: {e}")

    # Also try W1 characteristic for experimental commands
    if w1_chr is not None and mode not in (MODE_SHUTTER, MODE_VIDEO):
        try:
            await client.write_gatt_char(w1_chr, press, response=True)
            await asyncio.sleep(0.1)
            await client.write_gatt_char(w1_chr, release, response=True)
            print(f"  {label} (also sent via W1/0x2082)")
        except Exception as e:
            print(f"  {label} W1 write failed: {e}")


async def _send_hold_cmd(client, shutter_chr, mode: int, hold_seconds: float,
                         label: str, w1_chr=None):
    """Send a press, hold for a duration, then release."""
    press = bytes([mode, CMD_PRESS])
    release = bytes([mode, CMD_RELEASE])
    try:
        await client.write_gatt_char(shutter_chr, press, response=True)
        print(f"  {label} - holding...")
        await asyncio.sleep(hold_seconds)
        await client.write_gatt_char(shutter_chr, release, response=True)
        print(f"  {label} - released")
    except Exception as e:
        print(f"  {label} failed on 0x2083: {e}")

    if w1_chr is not None:
        try:
            await client.write_gatt_char(w1_chr, press, response=True)
            await asyncio.sleep(hold_seconds)
            await client.write_gatt_char(w1_chr, release, response=True)
            print(f"  {label} (also via W1/0x2082)")
        except Exception as e:
            print(f"  {label} W1 write failed: {e}")


async def _cmd_probe(client, shutter_chr, cmd: str):
    """Probe a mode byte by sending [N, 0x02] then [N, 0x00] to shutter chr.

    Usage: probe 6   (sends [0x06, 0x02] then [0x06, 0x00])
           probe 0x10 (sends [0x10, 0x02] then [0x10, 0x00])
    """
    parts = cmd.split()
    if len(parts) != 2:
        print("  Usage: probe <mode_byte>  (e.g., 'probe 6' or 'probe 0x10')")
        return
    try:
        mode_val = int(parts[1], 0)  # auto-detect base (decimal or 0x hex)
        if mode_val < 0 or mode_val > 255:
            raise ValueError("out of range")
    except ValueError:
        print(f"  Invalid mode byte: {parts[1]}")
        return

    press = bytes([mode_val, CMD_PRESS])
    release = bytes([mode_val, CMD_RELEASE])
    try:
        await client.write_gatt_char(shutter_chr, press, response=True)
        await asyncio.sleep(0.15)
        await client.write_gatt_char(shutter_chr, release, response=True)
        print(f"  Probed mode 0x{mode_val:02x}: sent [{mode_val:#04x}, 0x02] "
              f"then [{mode_val:#04x}, 0x00]")
    except Exception as e:
        print(f"  Probe failed: {e}")


async def _cmd_probe_all(client, shutter_chr):
    """Probe all 9 P1100 capability mode bytes one by one.

    Sends [mode, 0x02] then [mode, 0x00] for each mode discovered in the
    W1 capability map (excluding 0x02=shutter and 0x03=video which are known).
    Pauses between each so you can observe the camera's reaction.
    """
    # All modes from P1100 W1 capability map, excluding shutter (0x02) and video (0x03)
    p1100_modes = [
        (0x0F, "0x0F (tentative: OK/apply)"),
        (0x11, "0x11 (tentative: nav up)"),
        (0x12, "0x12 (tentative: nav down)"),
        (0x13, "0x13 (tentative: nav left)"),
        (0x14, "0x14 (tentative: nav right)"),
        (0x20, "0x20 (tentative: zoom in)"),
        (0x21, "0x21 (tentative: zoom out)"),
        (0x28, "0x28 (tentative: Fn1)"),
        (0x29, "0x29 (tentative: Fn2)"),
    ]

    print("  Probing all P1100 capability modes (excluding shutter/video)...")
    print("  Watch the camera and note what each mode does.\n")

    for mode_val, label in p1100_modes:
        press = bytes([mode_val, CMD_PRESS])
        release = bytes([mode_val, CMD_RELEASE])
        try:
            await client.write_gatt_char(shutter_chr, press, response=True)
            await asyncio.sleep(0.15)
            await client.write_gatt_char(shutter_chr, release, response=True)
            print(f"  [{label}] sent OK — what happened on camera?")
        except Exception as e:
            print(f"  [{label}] FAILED: {e}")

        # Wait so user can observe the camera
        await asyncio.sleep(1.5)

    print("\n  Done! Tell me which modes triggered which actions.")


async def _cmd_w1_write(client, w1_chr, cmd: str):
    """Write arbitrary hex bytes to the W1 characteristic.

    Usage: w1 06 02    (writes bytes [0x06, 0x02])
           w1 ff       (writes byte [0xff])
    """
    if w1_chr is None:
        print("  W1 characteristic not available on this camera.")
        return
    hex_str = cmd[3:].strip()
    try:
        data = bytes.fromhex(hex_str)
    except ValueError:
        print(f"  Invalid hex: '{hex_str}'. Use space-separated hex bytes, e.g., 'w1 06 02'")
        return
    try:
        await client.write_gatt_char(w1_chr, data, response=True)
        print(f"  Wrote to W1 (0x2082): {data.hex(' ')}")
    except Exception as e:
        print(f"  W1 write failed: {e}")


async def _cmd_read_all(client, service):
    """Read and display all readable characteristics in the Nikon service."""
    print("  Reading all characteristics in Nikon service:")
    for char in service.characteristics:
        props = char.properties
        uuid_short = char.uuid.split("-")[0]
        if "read" in props:
            try:
                val = await client.read_gatt_char(char)
                print(f"    {char.uuid} [{uuid_short}] = {val.hex(' ')} "
                      f"({props})")
            except Exception as e:
                print(f"    {char.uuid} [{uuid_short}] read error: {e} "
                      f"({props})")
        else:
            print(f"    {char.uuid} [{uuid_short}] (not readable) ({props})")


# ---------------------------------------------------------------------------
# BLE Service Discovery
# ---------------------------------------------------------------------------

async def discover_camera(device_or_address):
    """Connect to a BLE device and enumerate all services and characteristics.

    This is useful for reverse-engineering the protocol - it shows every
    service, characteristic, and descriptor available on the camera, along
    with their properties (read/write/notify/indicate) and current values.
    """
    print(f"\nConnecting to {device_or_address} for service discovery...")

    try:
        async with BleakClient(device_or_address, timeout=30.0) as client:
            print("  Connected!\n")
            print("=" * 70)
            print("  BLE Services and Characteristics")
            print("=" * 70)

            for service in client.services:
                print(f"\n  Service: {service.uuid}")
                print(f"  Description: {service.description or 'Unknown'}")

                for char in service.characteristics:
                    props = ", ".join(char.properties)
                    print(f"\n    Characteristic: {char.uuid}")
                    print(f"      Properties: {props}")
                    print(f"      Handle: {char.handle}")

                    # Try to read value if readable
                    if "read" in char.properties:
                        try:
                            value = await client.read_gatt_char(char)
                            print(f"      Value (hex): {value.hex(' ')}")
                            # Try to decode as ASCII
                            try:
                                text = value.decode("ascii", errors="replace")
                                if text.isprintable():
                                    print(f"      Value (ascii): {text}")
                            except Exception:
                                pass
                        except Exception as e:
                            print(f"      Read error: {e}")

                    # List descriptors
                    for desc in char.descriptors:
                        try:
                            desc_val = await client.read_gatt_descriptor(desc.handle)
                            print(f"      Descriptor: {desc.uuid} = {desc_val.hex(' ')}")
                        except Exception:
                            print(f"      Descriptor: {desc.uuid} (unreadable)")

            print("\n" + "=" * 70)
            print("  Discovery complete!")
            print("=" * 70)

            # Highlight known Nikon characteristics
            nikon_svc = client.services.get_service(SERVICE_UUID)
            if nikon_svc:
                print("\n  Known Nikon characteristics found:")
                known = {
                    REMOTE_PAIR_CHR_UUID: "REMOTE_PAIR (pairing handshake)",
                    REMOTE_SHUTTER_CHR_UUID: "REMOTE_SHUTTER (write [mode,cmd] for control)",
                    REMOTE_IND1_CHR_UUID: "REMOTE_IND1 (status indications)",
                    REMOTE_W1_CHR_UUID: "REMOTE_W1 (capability map: lists supported modes)",
                    REMOTE_R1_CHR_UUID: "REMOTE_R1 (readable status)",
                    REMOTE_R2_CHR_UUID: "REMOTE_R2 (readable status)",
                    "00002000-3dd4-4255-8d62-6dc7b9bd5561": "PAIR_CHR (Smart Device pairing)",
                    "00002001-3dd4-4255-8d62-6dc7b9bd5561": "UNK4/UNK7 (read/write, unknown)",
                    "00002002-3dd4-4255-8d62-6dc7b9bd5561": "ID_CHR (write device identity string)",
                    "00002003-3dd4-4255-8d62-6dc7b9bd5561": "Camera name (read)",
                    "00002004-3dd4-4255-8d62-6dc7b9bd5561": "Camera capabilities (read/write)",
                    "00002005-3dd4-4255-8d62-6dc7b9bd5561": "Unknown (read/write)",
                    "00002006-3dd4-4255-8d62-6dc7b9bd5561": "TIME_CHR (time sync, read/write)",
                    "00002007-3dd4-4255-8d62-6dc7b9bd5561": "GEO_CHR (GPS location, write)",
                    "00002008-3dd4-4255-8d62-6dc7b9bd5561": "NOT1 (notification, read/write/notify)",
                    "00002009-3dd4-4255-8d62-6dc7b9bd5561": "UNK0/UNK1 (status flags, read)",
                    "0000200b-3dd4-4255-8d62-6dc7b9bd5561": "Serial number (read)",
                    "00002a19-3dd4-4255-8d62-6dc7b9bd5561": "Battery level (read, 0x64=100%)",
                }
                for char in nikon_svc.characteristics:
                    label = known.get(char.uuid, "UNKNOWN - needs investigation")
                    props = ", ".join(char.properties)
                    print(f"    {char.uuid}  [{props}]")
                    print(f"      -> {label}")
            else:
                print("\n  Warning: Nikon service UUID not found!")
                print("  This device may not be a compatible Nikon camera.")

    except Exception as e:
        print(f"  Error during discovery: {e}")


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

            # BLE-level bonding (required by Nikon before GATT writes)
            agent_bus = await _ble_bond(client)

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

            # Look for the W1 writable characteristic (may be used for zoom/nav)
            w1_chr = service.get_characteristic(REMOTE_W1_CHR_UUID)
            if w1_chr:
                print("  Found W1 writable characteristic (potential zoom/nav).")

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
            print("  -------- Zoom (tentative: 0x20/0x21) --------")
            print("  +/=      - Zoom in (tele)")
            print("  -        - Zoom out (wide)")
            print("  z        - Continuous zoom in (hold 1s)")
            print("  x        - Continuous zoom out (hold 1s)")
            print("  -------- Navigation (tentative: 0x11-0x14,0x0F) --")
            print("  w/up     - Multi-selector up")
            print("  a/left   - Multi-selector left")
            print("  d/right  - Multi-selector right")
            print("  k/down   - Multi-selector down")
            print("  o/ok     - OK / apply")
            print("  -------- Function buttons (tentative) --------")
            print("  1        - Fn1 (0x28)")
            print("  2        - Fn2 (0x29)")
            print("  -------- Discovery / Protocol Testing --------")
            print("  probe N      - Send [N, 0x02]+[N, 0x00] to shutter chr")
            print("  probe all    - Probe all 9 P1100 capability modes")
            print("  w1 HH..      - Write hex bytes to W1 characteristic")
            print("  read         - Read all readable characteristics")
            print("  q            - Quit")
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
                    await _send_mode_cmd(client, shutter_chr, MODE_SHUTTER, "Shutter fired!")
                elif cmd == "s":
                    # Shutter press (bulb mode - hold open)
                    await client.write_gatt_char(
                        shutter_chr, bytes([MODE_SHUTTER, CMD_PRESS]), response=True)
                    print("  Shutter pressed (holding)...")
                elif cmd == "r":
                    # Shutter release
                    await client.write_gatt_char(
                        shutter_chr, bytes([MODE_SHUTTER, CMD_RELEASE]), response=True)
                    print("  Shutter released.")
                elif cmd == "v":
                    # Toggle video recording
                    await _send_mode_cmd(client, shutter_chr, MODE_VIDEO,
                                         "Video toggled!")
                    video_recording = not video_recording
                # --- Zoom commands ---
                elif cmd in ("+", "="):
                    await _send_mode_cmd(client, shutter_chr, MODE_ZOOM_IN,
                                         "Zoom in (tele)", w1_chr=w1_chr)
                elif cmd == "-":
                    await _send_mode_cmd(client, shutter_chr, MODE_ZOOM_OUT,
                                         "Zoom out (wide)", w1_chr=w1_chr)
                elif cmd == "z":
                    # Continuous zoom in (hold for 1 second)
                    await _send_hold_cmd(client, shutter_chr, MODE_ZOOM_IN,
                                         1.0, "Zoom in (hold 1s)", w1_chr=w1_chr)
                elif cmd == "x":
                    # Continuous zoom out (hold for 1 second)
                    await _send_hold_cmd(client, shutter_chr, MODE_ZOOM_OUT,
                                         1.0, "Zoom out (hold 1s)", w1_chr=w1_chr)
                # --- Navigation / multi-selector commands ---
                elif cmd in ("w", "up"):
                    await _send_mode_cmd(client, shutter_chr, MODE_NAV_UP,
                                         "Nav: up", w1_chr=w1_chr)
                elif cmd in ("k", "down"):
                    await _send_mode_cmd(client, shutter_chr, MODE_NAV_DOWN,
                                         "Nav: down", w1_chr=w1_chr)
                elif cmd in ("a", "left"):
                    await _send_mode_cmd(client, shutter_chr, MODE_NAV_LEFT,
                                         "Nav: left", w1_chr=w1_chr)
                elif cmd in ("d", "right"):
                    await _send_mode_cmd(client, shutter_chr, MODE_NAV_RIGHT,
                                         "Nav: right", w1_chr=w1_chr)
                elif cmd in ("o", "ok"):
                    await _send_mode_cmd(client, shutter_chr, MODE_NAV_OK,
                                         "Nav: OK", w1_chr=w1_chr)
                # --- Function buttons ---
                elif cmd == "1":
                    await _send_mode_cmd(client, shutter_chr, MODE_FN1,
                                         "Fn1", w1_chr=w1_chr)
                elif cmd == "2":
                    await _send_mode_cmd(client, shutter_chr, MODE_FN2,
                                         "Fn2", w1_chr=w1_chr)
                # --- Discovery / probe commands ---
                elif cmd == "probe all":
                    await _cmd_probe_all(client, shutter_chr)
                elif cmd.startswith("probe "):
                    await _cmd_probe(client, shutter_chr, cmd)
                elif cmd.startswith("w1 "):
                    await _cmd_w1_write(client, w1_chr, cmd)
                elif cmd == "read":
                    await _cmd_read_all(client, service)
                else:
                    print("  Unknown command. Type 'q' to quit.")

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

    # discover
    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover all BLE services/characteristics on a camera",
    )
    discover_parser.add_argument(
        "-a", "--address", type=str, default=None,
        help="Camera BLE address (if not specified, scans for Nikon cameras)",
    )
    discover_parser.add_argument(
        "-t", "--timeout", type=float, default=15.0,
        help="Scan timeout in seconds (default: 15)",
    )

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
    elif args.command == "discover":
        asyncio.run(cmd_discover(args))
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


async def cmd_discover(args):
    if args.address:
        await discover_camera(args.address)
    else:
        # Scan for Nikon cameras first, then discover the selected one
        devices = await scan_for_nikons(timeout=args.timeout)
        if not devices:
            return

        if len(devices) == 1:
            choice = 0
        else:
            print("\nSelect a camera to discover:")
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

        await discover_camera(devices[choice].address)


def cmd_delete(args):
    cameras = load_cameras()
    cameras = [c for c in cameras if c["address"].lower() != args.address.lower()]
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cameras, f, indent=2)
    print(f"Camera {args.address} deleted (if it existed).")


if __name__ == "__main__":
    main()
