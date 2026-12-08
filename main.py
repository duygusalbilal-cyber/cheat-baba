import ctypes
from ctypes import wintypes
import queue
import threading
import customtkinter as ctk
from memory_engine import CheatEngineCore

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

psapi = ctypes.WinDLL("psapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def list_processes() -> list[tuple[int, str]]:
    arr = (wintypes.DWORD * 2048)()
    cb_needed = wintypes.DWORD(0)
    if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(cb_needed)):
        return []
    count = cb_needed.value // ctypes.sizeof(wintypes.DWORD)
    procs: list[tuple[int, str]] = []
    name_buf = ctypes.create_unicode_buffer(260)
    for i in range(count):
        pid = int(arr[i])
        if pid <= 4:
            continue
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h:
            size = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(h, 0, name_buf, ctypes.byref(size)):
                procs.append((pid, name_buf.value.rsplit("\\", 1)[-1]))
            kernel32.CloseHandle(h)
    procs.sort(key=lambda x: x[1].lower())
    return procs


class CheatBabaApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Cheat Baba — Memory Scanner")
        self.geometry("960x640")
        self.minsize(820, 540)
        self.engine = CheatEngineCore()
        self.log_queue: queue.Queue[str] = queue.Queue()
        self.stop_event = threading.Event()
        self.proc_map: dict[str, tuple[int, str]] = {}
        self._build_ui()
        self._refresh_processes()
        self.after(120, self._poll_queue)

    def _build_ui(self):
        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=12, pady=(12, 6))
        ctk.CTkLabel(top, text="Surec:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=(10, 6))
        self.proc_combo = ctk.CTkComboBox(top, width=320, values=[])
        self.proc_combo.pack(side="left", padx=4)
        ctk.CTkButton(top, text="Yenile", width=75, command=self._refresh_processes).pack(side="left", padx=4)
        ctk.CTkButton(top, text="Baglan", width=85, fg_color="#1f6aa5", command=self._attach_selected).pack(side="left", padx=4)
        ctk.CTkButton(top, text="Ayir", width=70, fg_color="#5a3232", command=self._detach_process).pack(side="left", padx=4)
        self.status_lbl = ctk.CTkLabel(top, text="Bagli degil", text_color="#f59e0b")
        self.status_lbl.pack(side="right", padx=12)

        scan_bar = ctk.CTkFrame(self)
        scan_bar.pack(fill="x", padx=12, pady=6)
        ctk.CTkLabel(scan_bar, text="Deger:").pack(side="left", padx=(10, 4))
        self.val_entry = ctk.CTkEntry(scan_bar, width=130, placeholder_text="orn: 4459297")
        self.val_entry.pack(side="left", padx=4)
        ctk.CTkLabel(scan_bar, text="Tip:").pack(side="left", padx=(8, 4))
        self.type_combo = ctk.CTkComboBox(scan_bar, width=95, values=["int32", "int64", "float", "double"])
        self.type_combo.set("int32")
        self.type_combo.pack(side="left", padx=4)
        ctk.CTkLabel(scan_bar, text="Adim:").pack(side="left", padx=(8, 4))
        self.step_combo = ctk.CTkComboBox(scan_bar, width=70, values=["1", "4"])
        self.step_combo.set("1")
        self.step_combo.pack(side="left", padx=4)
        self.first_btn = ctk.CTkButton(scan_bar, text="First Scan", width=95, command=self._first_scan)
        self.first_btn.pack(side="left", padx=4)
        self.next_btn = ctk.CTkButton(scan_bar, text="Next Scan", width=95, command=self._next_scan)
        self.next_btn.pack(side="left", padx=4)
        self.stop_btn = ctk.CTkButton(scan_bar, text="Durdur", width=75, fg_color="#7f1d1d", command=self._stop_scan)
        self.stop_btn.pack(side="left", padx=4)
        self.count_lbl = ctk.CTkLabel(scan_bar, text="Adres: 0", font=ctk.CTkFont(weight="bold"))
        self.count_lbl.pack(side="right", padx=12)

        write_bar = ctk.CTkFrame(self)
        write_bar.pack(fill="x", padx=12, pady=6)
        ctk.CTkLabel(write_bar, text="Secili / Tum Adreslere Yaz:").pack(side="left", padx=(10, 6))
        self.write_entry = ctk.CTkEntry(write_bar, width=150, placeholder_text="yeni deger")
        self.write_entry.pack(side="left", padx=4)
        ctk.CTkButton(write_bar, text="Tumu Yaz", width=95, fg_color="#15803d", command=self._write_all).pack(side="left", padx=4)
        ctk.CTkButton(write_bar, text="Secileni Yaz", width=105, command=self._write_selected).pack(side="left", padx=4)
        ctk.CTkButton(write_bar, text="Degerleri Tazele", width=120, command=self._refresh_vals).pack(side="left", padx=4)

        self.progress = ctk.CTkProgressBar(self)
        self.progress.pack(fill="x", padx=12, pady=(4, 2))
        self.progress.set(0)
        self.prog_lbl = ctk.CTkLabel(self, text="Hazir", anchor="w")
        self.prog_lbl.pack(fill="x", padx=14, pady=(0, 6))

        mid = ctk.CTkFrame(self)
        mid.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        left = ctk.CTkFrame(mid)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6), pady=6)
        ctk.CTkLabel(left, text="Bulunan Adresler (Ilk 200)", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8, pady=(6, 2))
        self.addr_box = ctk.CTkTextbox(left, font=ctk.CTkFont(family="Consolas", size=12))
        self.addr_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        right = ctk.CTkFrame(mid)
        right.pack(side="right", fill="both", expand=True, padx=(6, 0), pady=6)
        ctk.CTkLabel(right, text="Islem Kayitlari", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8, pady=(6, 2))
        self.log_box = ctk.CTkTextbox(right, font=ctk.CTkFont(family="Consolas", size=12), state="disabled")
        self.log_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _validate_input(self, raw_str: str, val_type: str):
        return float(raw_str.replace(",", ".")) if val_type.lower() == "float" else int(raw_str)

    def _log(self, msg: str):
        self.log_queue.put(msg)

    def _set_progress(self, val: float, text: str):
        self.after(0, lambda: (self.progress.set(max(0.0, min(1.0, val))), self.prog_lbl.configure(text=text)))

    def _refresh_processes(self):
        procs = list_processes()
        self.proc_map.clear()
        labels = []
        for pid, name in procs:
            label = f"{name} (PID: {pid})"
            self.proc_map[label] = (pid, name)
            labels.append(label)
        self.proc_combo.configure(values=labels)
        if labels and self.proc_combo.get() not in self.proc_map:
            self.proc_combo.set(labels[0])
        self._log(f"[INFO] {len(labels)} surec listelendi.")

    def _attach_selected(self):
        sel = self.proc_combo.get()
        if sel not in self.proc_map:
            messagebox.showwarning("Uyari", "Gecerli bir surec secin.")
            return
        pid, name = self.proc_map[sel]
        ok, info = self.engine.attach(pid, name)
        if ok:
            self.status_lbl.configure(text=info, text_color="#22c55e")
            self._log(f"[OK] {info}")
            self._render_addresses()
        else:
            self.status_lbl.configure(text="Baglanti hatasi", text_color="#ef4444")
            self._log(f"[HATA] {info}")
            messagebox.showerror("Baglanti Hatasi", info)

    def _detach_process(self):
        self.engine.detach()
        self.status_lbl.configure(text="Bagli degil", text_color="#f59e0b")
        self.count_lbl.configure(text="Adres: 0")
        self._render_addresses()
        self._log("[INFO] Surec baglantisi ayrildi.")

    def _stop_scan(self):
        self.stop_event.set()
        self._log("[INFO] Durdurma istegi gonderildi.")

    def _first_scan(self):
        if not self.engine.handle:
            messagebox.showwarning("Uyari", "Once bir surece baglanin.")
            return
        raw_val = self.val_entry.get().strip()
        val_type = self.type_combo.get().strip().lower()
        step = int(self.step_combo.get().strip() or "1")
        try:
            True if ".." in raw_val else self._validate_input(raw_val, val_type)
        except ValueError:
            messagebox.showwarning("Uyari", f"Gecerli bir {val_type} degeri girin.")
            return
        self.stop_event.clear()
        self.first_btn.configure(state="disabled")
        self.next_btn.configure(state="disabled")

        def worker():
            try:
                res = self.engine.first_scan(raw_val, val_type=val_type, step=step, progress_cb=self._set_progress, stop_cb=self.stop_event.is_set)
                self._log(f"[FIRST SCAN] Tip={val_type} Adim={step} Deger={raw_val} -> {len(res)} adres.")
                self.after(0, self._render_addresses)
            except Exception as exc:
                self._log(f"[HATA] First scan: {exc}")
            finally:
                self.after(0, lambda: (self.first_btn.configure(state="normal"), self.next_btn.configure(state="normal")))

        threading.Thread(target=worker, daemon=True).start()

    def _next_scan(self):
        if not self.engine.handle or not self.engine.entries:
            messagebox.showwarning("Uyari", "Once First Scan yapin.")
            return
        raw_val = self.val_entry.get().strip()
        active_type = self.engine.entries[0].val_type
        try:
            self._validate_input(raw_val, active_type)
        except ValueError:
            messagebox.showwarning("Uyari", f"Gecerli bir {active_type} degeri girin.")
            return
        self.first_btn.configure(state="disabled")
        self.next_btn.configure(state="disabled")

        def worker():
            try:
                res = self.engine.next_scan(raw_val, progress_cb=self._set_progress)
                self._log(f"[NEXT SCAN] Tip={active_type} Deger={raw_val} -> {len(res)} adres kaldi.")
                self.after(0, self._render_addresses)
            except Exception as exc:
                self._log(f"[HATA] Next scan: {exc}")
            finally:
                self.after(0, lambda: (self.first_btn.configure(state="normal"), self.next_btn.configure(state="normal")))

        threading.Thread(target=worker, daemon=True).start()

    def _write_all(self):
        if not self.engine.entries:
            return
        raw_val = self.write_entry.get().strip()
        try:
            self._validate_input(raw_val, self.engine.entries[0].val_type)
        except ValueError:
            messagebox.showwarning("Uyari", "Yazilacak gecerli bir deger girin.")
            return
        ok = self.engine.write_all_values(raw_val)
        self._log(f"[YAZMA] {ok}/{len(self.engine.entries)} adrese {raw_val} yazildi.")
        self._render_addresses()

    def _write_selected(self):
        if not self.engine.entries:
            return
        raw_val = self.write_entry.get().strip()
        target_type = self.engine.entries[0].val_type
        try:
            self._validate_input(raw_val, target_type)
        except ValueError:
            messagebox.showwarning("Uyari", "Yazilacak gecerli bir deger girin.")
            return
        sel_text = ""
        try:
            sel_text = self.addr_box.get("sel.first", "sel.last").strip()
        except Exception:
            pass
        if not sel_text:
            sel_text = self.addr_box.get("1.0", "1.end").strip()
        if "0x" in sel_text:
            addr = int(sel_text.split("0x", 1)[1].split()[0], 16)
            if self.engine.write_value(addr, raw_val, target_type):
                self._log(f"[YAZMA] 0x{addr:X} ({target_type}) adresine {raw_val} yazildi.")
                self._refresh_vals()
            else:
                self._log(f"[HATA] 0x{addr:X} adresine yazilamadi.")

    def _refresh_vals(self):
        if not self.engine.entries:
            return
        self.engine.refresh_values()
        self._render_addresses()
        self._log("[INFO] Adres degerleri guncellendi.")

    def _render_addresses(self):
        self.count_lbl.configure(text=f"Adres: {len(self.engine.entries)}")
        self.addr_box.delete("1.0", "end")
        for item in self.engine.entries[:200]:
            self.addr_box.insert("end", f"0x{item.address:016X} [{item.val_type}] -> {item.value}\n")

    def _poll_queue(self):
        while not self.log_queue.empty():
            line = self.log_queue.get_nowait()
            self.log_box.configure(state="normal")
            self.log_box.insert("end", line + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
        self.after(120, self._poll_queue)


if __name__ == "__main__":
    app = CheatBabaApp()
    app.mainloop()
