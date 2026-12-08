import ctypes
from ctypes import wintypes
from dataclasses import dataclass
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
ULONG_PTR = ctypes.c_size_t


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
    value: int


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

    def first_scan_int32(
        self,
        target_value: int,
        progress_cb: Optional[Callable[[float, str], None]] = None,
        stop_cb: Optional[Callable[[], bool]] = None,
    ) -> list[ScanEntry]:
        if not self.handle:
            raise RuntimeError("Once bir surece baglanin.")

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
                and region_size < 64 * 1024 * 1024
            )

            if readable:
                raw = self._read_bytes(base, region_size)
                if raw and len(raw) >= 4:
                    limit = len(raw) - 4
                    i = 0
                    while i <= limit:
                        val = int.from_bytes(raw[i : i + 4], "little", signed=True)
                        if val == target_value:
                            found.append(ScanEntry(address=base + i, value=val))
                        i += 4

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
            raw = self._read_bytes(item.address, 4)
            if raw and len(raw) == 4:
                cur = int.from_bytes(raw, "little", signed=True)
                if cur == new_value:
                    filtered.append(ScanEntry(address=item.address, value=cur))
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
            raw = self._read_bytes(item.address, 4)
            if raw and len(raw) == 4:
                item.value = int.from_bytes(raw, "little", signed=True)
        return self.entries

    def write_int32(self, address: int, value: int) -> bool:
        data = int(value).to_bytes(4, "little", signed=True)
        return self._write_bytes(address, data)

    def write_all_int32(self, value: int) -> int:
        ok_count = 0
        for item in self.entries:
            if self.write_int32(item.address, value):
                item.value = value
                ok_count += 1
        return ok_count
