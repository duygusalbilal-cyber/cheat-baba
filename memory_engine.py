import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import struct
from typing import Callable, Optional

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100

SIZE_T = ctypes.c_size_t


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", SIZE_T),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL

kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL

kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    SIZE_T,
]
kernel32.VirtualQueryEx.restype = SIZE_T

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


@dataclass
class ScanEntry:
    address: int
    value: object
    val_type: str = "int32"


class CheatEngineCore:
    def __init__(self):
        self.handle: Optional[int] = None
        self.pid: Optional[int] = None
        self.process_name: str = ""
        self.entries: list[ScanEntry] = []

    def attach(self, pid: int, name: str = "") -> tuple[bool, str]:
        self.detach()
        access = (
            PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION
        )
        h = kernel32.OpenProcess(access, False, int(pid))
        if not h:
            err = ctypes.get_last_error()
            return False, f"Surec acilamadi (Hata kodu: {err}). Yonetici olarak calistirin."
        self.handle = h
        self.pid = int(pid)
        self.process_name = name
        self.entries.clear()
        return True, f"Baglanildi: {name or 'PID'} ({self.pid})"

    def detach(self) -> None:
        if self.handle:
            kernel32.CloseHandle(self.handle)
            self.handle = None
        self.pid = None
        self.process_name = ""
        self.entries.clear()

    def _read_bytes(self, addr: int, size: int) -> Optional[bytes]:
        if not self.handle:
            return None
        buf = ctypes.create_string_buffer(size)
        bytes_read = SIZE_T(0)
        ok = kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(addr),
            buf,
            size,
            ctypes.byref(bytes_read),
        )
        if not ok or bytes_read.value == 0:
            return None
        return buf.raw[: bytes_read.value]

    def _write_bytes(self, addr: int, data: bytes) -> bool:
        if not self.handle:
            return False
        buf = ctypes.create_string_buffer(data, len(data))
        written = SIZE_T(0)
        ok = kernel32.WriteProcessMemory(
            self.handle,
            ctypes.c_void_p(addr),
            buf,
            len(data),
            ctypes.byref(written),
        )
        return bool(ok and written.value == len(data))

    @staticmethod
    def _pack_value(val_type: str, raw_str: str) -> bytes:
        t = val_type.lower()
        if t == "int64":
            return int(raw_str).to_bytes(8, "little", signed=True)
        if t == "float":
            return struct.pack("<f", float(raw_str.replace(",", ".")))
        return int(raw_str).to_bytes(4, "little", signed=True)

    @staticmethod
    def _unpack_value(val_type: str, chunk: bytes):
        t = val_type.lower()
        if t == "int64":
            return int.from_bytes(chunk[:8], "little", signed=True)
        if t == "float":
            return struct.unpack("<f", chunk[:4])[0]
        return int.from_bytes(chunk[:4], "little", signed=True)

    def first_scan(
        self,
        raw_value: str,
        val_type: str = "int32",
        step: int = 1,
        progress_cb: Optional[Callable[[float, str], None]] = None,
        stop_cb: Optional[Callable[[], bool]] = None,
    ) -> list[ScanEntry]:
        if not self.handle:
            raise RuntimeError("Once bir surece baglanin.")

        target_bytes = self._pack_value(val_type, raw_value)
        width = len(target_bytes)
        stride = max(1, int(step))
        found: list[ScanEntry] = []
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        max_addr = 0x7FFFFFFFFFFF

        while addr < max_addr:
            if stop_cb and stop_cb():
                break

            ret = kernel32.VirtualQueryEx(
                self.handle,
                ctypes.c_void_p(addr),
                ctypes.byref(mbi),
                mbi_size,
            )
            if not ret:
                break

            base = mbi.BaseAddress or 0
            region_size = int(mbi.RegionSize or 0)
            if region_size <= 0:
                break

            readable = (
                mbi.State == MEM_COMMIT
                and (mbi.Protect & PAGE_NOACCESS) == 0
                and (mbi.Protect & PAGE_GUARD) == 0
                and region_size < 256 * 1024 * 1024
            )

            if readable:
                raw = self._read_bytes(base, region_size)
                if raw and len(raw) >= width:
                    limit = len(raw) - width
                    for i in range(0, limit + 1, stride):
                        if raw[i : i + width] == target_bytes:
                            val = self._unpack_value(val_type, raw[i : i + width])
                            found.append(ScanEntry(address=base + i, value=val, val_type=val_type))

            if progress_cb:
                pct = min(0.98, base / max_addr)
                progress_cb(pct, f"Taraniyor: 0x{base:X} | Bulunan: {len(found)}")

            next_addr = base + region_size
            if next_addr <= addr:
                break
            addr = next_addr

        self.entries = found
        if progress_cb:
            progress_cb(1.0, f"First Scan tamamlandi: {len(self.entries)} adres")
        return self.entries

    def first_scan_int32(
        self,
        target_value: int,
        progress_cb: Optional[Callable[[float, str], None]] = None,
        stop_cb: Optional[Callable[[], bool]] = None,
    ) -> list[ScanEntry]:
        return self.first_scan(str(target_value), "int32", step=4, progress_cb=progress_cb, stop_cb=stop_cb)

    def next_scan_int32(
        self,
        new_value: int,
        progress_cb: Optional[Callable[[float, str], None]] = None,
    ) -> list[ScanEntry]:
        if not self.handle:
            raise RuntimeError("Once bir surece baglanin.")

        filtered: list[ScanEntry] = []
        total = max(1, len(self.entries))

        for idx, item in enumerate(self.entries, start=1):
            width = 8 if item.val_type == "int64" else 4
            raw = self._read_bytes(item.address, width)
            if raw and len(raw) == width:
                cur = self._unpack_value(item.val_type, raw)
                match = (abs(cur - float(new_value)) < 0.01) if item.val_type == "float" else (cur == int(new_value))
                if match:
                    filtered.append(ScanEntry(address=item.address, value=cur, val_type=item.val_type))
            if progress_cb and idx % 250 == 0:
                progress_cb(idx / total, f"Filtreleniyor: {idx}/{total}")

        self.entries = filtered
        if progress_cb:
            progress_cb(1.0, f"Next Scan tamamlandi: {len(self.entries)} adres")
        return self.entries

    def refresh_values(self) -> list[ScanEntry]:
        if not self.handle:
            return []
        for item in self.entries:
            width = 8 if item.val_type == "int64" else 4
            raw = self._read_bytes(item.address, width)
            if raw and len(raw) == width:
                item.value = self._unpack_value(item.val_type, raw)
        return self.entries

    def write_value(self, address: int, raw_value: str, val_type: str = "int32") -> bool:
        data = self._pack_value(val_type, raw_value)
        return self._write_bytes(address, data)

    def write_int32(self, address: int, value: int) -> bool:
        return self.write_value(address, str(value), "int32")

    def write_all_int32(self, value: int) -> int:
        ok_count = 0
        for item in self.entries:
            v_str = str(float(value)) if item.val_type == "float" else str(int(value))
            if self.write_value(item.address, v_str, item.val_type):
                item.value = float(value) if item.val_type == "float" else int(value)
                ok_count += 1
        return ok_count
