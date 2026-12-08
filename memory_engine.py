import ctypes
from ctypes import wintypes
import struct
import threading

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READWRITE = 0x40

SIZE_T = ctypes.c_size_t
DWORD = wintypes.DWORD
BOOL = wintypes.BOOL
HANDLE = wintypes.HANDLE
LPCVOID = wintypes.LPCVOID
LPVOID = wintypes.LPVOID


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", DWORD),
        ("Protect", DWORD),
        ("Type", DWORD),
    ]


kernel32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
kernel32.OpenProcess.restype = HANDLE

kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.CloseHandle.restype = BOOL

kernel32.VirtualQueryEx.argtypes = [
    HANDLE,
    LPCVOID,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    SIZE_T,
]
kernel32.VirtualQueryEx.restype = SIZE_T

kernel32.VirtualProtectEx.argtypes = [
    HANDLE,
    LPVOID,
    SIZE_T,
    DWORD,
    ctypes.POINTER(DWORD),
]
kernel32.VirtualProtectEx.restype = BOOL

kernel32.ReadProcessMemory.argtypes = [
    HANDLE,
    LPCVOID,
    LPVOID,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.ReadProcessMemory.restype = BOOL

kernel32.WriteProcessMemory.argtypes = [
    HANDLE,
    LPVOID,
    LPCVOID,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.WriteProcessMemory.restype = BOOL


TYPE_SIZES = {
    "int32": 4,
    "int64": 8,
    "float": 4,
    "double": 8,
}


def pack_value(val_type: str, raw_text: str) -> bytes:
    t = val_type.lower().strip()
    s = raw_text.strip()
    if t == "int32":
        return struct.pack("<i", int(s, 0))
    if t == "int64":
        return struct.pack("<q", int(s, 0))
    if t == "float":
        return struct.pack("<f", float(s.replace(",", ".")))
    if t == "double":
        return struct.pack("<d", float(s.replace(",", ".")))
    if t == "ascii":
        return raw_text.encode("ascii", errors="ignore")
    if t == "utf16":
        return raw_text.encode("utf-16-le", errors="ignore")
    raise ValueError(f"Desteklenmeyen tip: {val_type}")


def unpack_value(val_type: str, data: bytes):
    t = val_type.lower().strip()
    if t == "int32" and len(data) >= 4:
        return struct.unpack("<i", data[:4])[0]
    if t == "int64" and len(data) >= 8:
        return struct.unpack("<q", data[:8])[0]
    if t == "float" and len(data) >= 4:
        return round(struct.unpack("<f", data[:4])[0], 4)
    if t == "double" and len(data) >= 8:
        return round(struct.unpack("<d", data[:8])[0], 4)
    if t == "ascii":
        return data.decode("ascii", errors="replace").split("\x00", 1)[0]
    if t == "utf16":
        return data.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    return None


def parse_range(raw_text: str, val_type: str):
    if ".." not in raw_text:
        return None
    left, right = raw_text.split("..", 1)
    t = val_type.lower().strip()
    if t in ("int32", "int64"):
        return int(left.strip(), 0), int(right.strip(), 0)
    if t in ("float", "double"):
        return float(left.strip().replace(",", ".")), float(right.strip().replace(",", "."))
    return None


class CheatEngineCore:
    def __init__(self):
        self.pid = None
        self.handle = None
        self.results = []
        self._stop_event = threading.Event()
        self.max_results = 5000

    @property
    def is_attached(self) -> bool:
        return bool(self.handle)

    @property
    def connected(self) -> bool:
        return bool(self.handle)

    def attach(self, pid: int, *_args, **_kwargs):
        self.detach()
        try:
            pid_int = int(pid)
        except Exception as exc:
            return False, f"Gecersiz PID ({pid}): {exc}"

        ctypes.set_last_error(0)
        access = (
            PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION
        )
        h = kernel32.OpenProcess(access, False, pid_int)
        if not h:
            err = ctypes.get_last_error()
            return (
                False,
                f"PID {pid_int} icin OpenProcess basarisiz (WinError {err}). Uygulamayi Yonetici olarak calistirin.",
            )

        self.pid = pid_int
        self.handle = h
        return True, f"Baglanildi: PID {self.pid}"

    def open_process(self, pid: int):
        return self.attach(pid)

    def detach(self):
        if self.handle:
            try:
                kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None
        self.pid = None

    def disconnect(self):
        self.detach()

    def stop(self):
        self._stop_event.set()

    def read_bytes(self, address: int, size: int):
        if not self.handle or size <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        read_len = SIZE_T(0)
        ok = kernel32.ReadProcessMemory(
            self.handle, LPCVOID(address), buf, size, ctypes.byref(read_len)
        )
        if not ok or read_len.value == 0:
            return None
        return buf.raw[: read_len.value]

    def write_bytes_safe(self, address: int, data: bytes):
        if not self.handle:
            return False, "Herhangi bir surece bagli degil."
        if not data:
            return False, "Yazilacak veri bos."

        size = len(data)
        old_protect = DWORD(0)
        protected = kernel32.VirtualProtectEx(
            self.handle,
            LPVOID(address),
            size,
            PAGE_EXECUTE_READWRITE,
            ctypes.byref(old_protect),
        )
        protect_err = ctypes.get_last_error() if not protected else 0

        written = SIZE_T(0)
        ok = kernel32.WriteProcessMemory(
            self.handle,
            LPVOID(address),
            LPCVOID(data),
            size,
            ctypes.byref(written),
        )
        write_err = ctypes.get_last_error() if not ok else 0

        if protected:
            restore_old = DWORD(0)
            kernel32.VirtualProtectEx(
                self.handle,
                LPVOID(address),
                size,
                old_protect.value,
                ctypes.byref(restore_old),
            )

        if ok and written.value == size:
            return True, f"0x{address:X} adresine {written.value} bayt yazildi."

        reason = []
        if not protected:
            reason.append(f"VirtualProtectEx WinError {protect_err}")
        if not ok or written.value != size:
            reason.append(f"WriteProcessMemory WinError {write_err} ({written.value}/{size})")
        return False, " / ".join(reason)

    def write_value(self, address: int, val_type: str, raw_value: str):
        try:
            payload = pack_value(val_type, raw_value)
        except Exception as exc:
            return False, f"Gecersiz deger/tip: {exc}"
        return self.write_bytes_safe(address, payload)

    def write(self, address: int, val_type: str, raw_value: str):
        return self.write_value(address, val_type, raw_value)

    def _iter_readable_regions(self):
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION()
        max_addr = 0x7FFFFFFFFFFF
        while addr < max_addr and not self._stop_event.is_set():
            res = kernel32.VirtualQueryEx(
                self.handle, LPCVOID(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
            )
            if res == 0:
                break
            region_size = int(mbi.RegionSize)
            if region_size <= 0:
                break
            is_committed = mbi.State == MEM_COMMIT
            is_guarded = bool(mbi.Protect & PAGE_GUARD) or bool(mbi.Protect & PAGE_NOACCESS)
            if is_committed and not is_guarded:
                yield int(mbi.BaseAddress), region_size
            next_addr = int(mbi.BaseAddress) + region_size
            if next_addr <= addr:
                break
            addr = next_addr

    def first_scan(
        self,
        raw_value: str,
        val_type: str = "int32",
        step: int = 4,
        on_progress=None,
        progress_cb=None,
        **_kwargs,
    ):
        cb = progress_cb or on_progress
        self._stop_event.clear()
        self.results = []
        if not self.handle:
            return self.results

        t = val_type.lower().strip()
        step = max(1, int(step))
        rng = parse_range(raw_value, t)
        target_bytes = None if rng else pack_value(t, raw_value)

        if t in ("ascii", "utf16"):
            elem_size = len(target_bytes)
            scan_step = 1 if t == "ascii" else 2
        else:
            elem_size = TYPE_SIZES[t]
            scan_step = step

        matches = []
        chunk_size = 2 * 1024 * 1024

        for base_addr, region_size in self._iter_readable_regions():
            if self._stop_event.is_set():
                break
            if cb:
                try:
                    cb(base_addr)
                except TypeError:
                    try:
                        cb(base_addr, region_size)
                    except Exception:
                        pass
                except Exception:
                    pass

            offset = 0
            while offset < region_size and not self._stop_event.is_set():
                to_read = min(chunk_size, region_size - offset)
                data = self.read_bytes(base_addr + offset, to_read)
                if data and len(data) >= elem_size:
                    limit = len(data) - elem_size + 1
                    if rng is not None:
                        low, high = rng
                        for i in range(0, limit, scan_step):
                            val = unpack_value(t, data[i : i + elem_size])
                            if val is not None and low <= val <= high:
                                matches.append({"address": base_addr + offset + i, "type": t, "value": val})
                                if len(matches) >= self.max_results:
                                    self.results = matches
                                    return self.results
                    else:
                        if t in ("ascii", "utf16"):
                            idx = data.find(target_bytes, 0)
                            while idx != -1:
                                if idx % scan_step == 0:
                                    matches.append({"address": base_addr + offset + idx, "type": t, "value": raw_value})
                                    if len(matches) >= self.max_results:
                                        self.results = matches
                                        return self.results
                                idx = data.find(target_bytes, idx + 1)
                        else:
                            for i in range(0, limit, scan_step):
                                if data[i : i + elem_size] == target_bytes:
                                    val = unpack_value(t, data[i : i + elem_size])
                                    matches.append({"address": base_addr + offset + i, "type": t, "value": val})
                                    if len(matches) >= self.max_results:
                                        self.results = matches
                                        return self.results
                offset += to_read

        self.results = matches
        return self.results

    def next_scan(self, raw_value: str = "", mode: str = "exact", **_kwargs):
        if not self.handle or not self.results:
            self.results = []
            return self.results

        m = mode.lower().strip()
        rng = parse_range(raw_value, self.results[0]["type"]) if (m == "exact" and raw_value) else None
        filtered = []

        for item in self.results:
            addr = item["address"]
            t = item["type"]
            prev_val = item["value"]

            if t in ("ascii", "utf16"):
                read_len = max(len(raw_value) * (2 if t == "utf16" else 1) + 16, 32)
            else:
                read_len = TYPE_SIZES[t]

            raw = self.read_bytes(addr, read_len)
            if not raw:
                continue
            cur_val = unpack_value(t, raw)
            if cur_val is None:
                continue

            if m == "changed":
                if cur_val != prev_val:
                    filtered.append({"address": addr, "type": t, "value": cur_val})
            elif m == "unchanged":
                if cur_val == prev_val:
                    filtered.append({"address": addr, "type": t, "value": cur_val})
            else:
                if rng is not None:
                    low, high = rng
                    if isinstance(cur_val, (int, float)) and low <= cur_val <= high:
                        filtered.append({"address": addr, "type": t, "value": cur_val})
                else:
                    if str(cur_val) == raw_value.strip():
                        filtered.append({"address": addr, "type": t, "value": cur_val})

        self.results = filtered
        return self.results

    def refresh_values(self, **_kwargs):
        if not self.handle or not self.results:
            return self.results
        for item in self.results:
            t = item["type"]
            read_len = 64 if t in ("ascii", "utf16") else TYPE_SIZES[t]
            raw = self.read_bytes(item["address"], read_len)
            if raw:
                val = unpack_value(t, raw)
                if val is not None:
                    item["value"] = val
        return self.results


MemoryEngine = CheatEngineCore
