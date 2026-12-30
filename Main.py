from customtkinter import *
from CTkListbox import *
import subprocess
import ctypes, sys
import psutil
from tkinter import filedialog
import hashlib
import pefile
import urllib.request
import os

set_appearance_mode('system')
set_default_color_theme('blue')

if not ctypes.windll.shell32.IsUserAnAdmin():
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, __file__, None, 1)
    sys.exit()

processes = [p.info['name'] for p in psutil.process_iter(['name']) if p.info['name']]
unsecure = {
    '.exe', '.dll', '.sys', '.scr', '.bat', '.cmd', '.ps1', 
    '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.msi', 
    '.msp', '.jar', '.py', '.pyw', '.com', '.hta', '.cpl'
}
BAD_HASHES = set()
try:
    url = "https://raw.githubusercontent.com/amitambekar510/Malicious-Hash-Threat-List/refs/heads/main/hashes/sha256/malicious_SHA256_hashes_aa.txt"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    raw = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="ignore").splitlines()
    BAD_HASHES = {l.strip().lower() for l in raw if l.strip() and not l.startswith("#")}
except Exception:
    pass

BAD_HASHES.add("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")

BAD_APIS = {
    b"virtualallocex", b"writeprocessmemory", b"createremotethread",
    b"ntunmapviewofsection", b"queueuserapc", b"setthreadcontext",
    b"resumethread", b"openprocess", b"setwindowshookexa",
    b"setwindowshookexw", b"getasynckeystate", b"getkeystate",
    b"bitblt", b"urldownloadtofilea", b"urldownloadtofilew",
    b"winexec", b"shellexecutea", b"shellexecutew",
    b"isdebuggerpresent", b"checkremotedebuggerpresent", b"ntqueryinformationprocess",
}

BAD_STRINGS = [
    b"eicar-standard-antivirus-test-file", b"powershell.exe -encodedcommand",
    b"-windowstyle hidden", b"-executionpolicy bypass", b"invoke-expression",
    b"set-mppreference -disablerealtimemonitoring", b"vssadmin.exe delete shadows",
    b"bcdedit /set {default} recoveryenabled no", b"wbadmin delete catalog",
    b"currentversion\\run", b"currentversion\\runonce", b"winlogon\\shell",
    b"stratum+tcp://", b"xmrig", b"login data", b"wallet.dat",
    b"your files are encrypted", b".onion", b"tor2web", b"cmd.exe /c",
]
#DEFs
def checker(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except (PermissionError, OSError):
        return "Access denied or file is locked."

    if hashlib.sha256(data).hexdigest().lower() in BAD_HASHES:
        return "Hash in this file matches known malware!"

    data_lower = data.lower()
    if any(s in data_lower for s in BAD_STRINGS):
        return "Warning! Dangerous code execution, one of the most dangerous labels in Unmasker."

    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories()

        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name and imp.name.lower() in BAD_APIS:
                    return "Warning! Dangerous API calls, the most dangerous label in Unmasker."

        if any(s.get_entropy() > 7.0 for s in pe.sections):
            return "The file is encrypted/packed: file is potentially dangerous."
    except Exception:
        pass

    return "Not found anything. This file seems to be clean."

def check(fol):
    total = 0
    checked = 0
    for root,dirs,files in os.walk(fol):
        for file in files:
            if os.path.splitext(file)[1].lower() in unsecure:
                if checker(os.path.join(root,file)) not in ("Not found anything. This file seems to be clean.", "Access denied or file is locked."):
                    total+=1
            checked += 1
    return [total, checked]

def open_unmasker():
    win = CTkToplevel()
    win.title("Unmasker Security")
    win.iconbitmap('icon.ico')
    win.geometry("320x350")

    def choose_file():
        path = filedialog.askopenfilename(parent=win, title="Choose file", filetypes=[("All Files", "*.*")])
        if path:
            check_file(path)

    def check_file(path):
        result.configure(text="Processing...",font = 'Arial')
        win.update() 

        with open(path, "rb") as f:
            data = f.read()

        if hashlib.sha256(data).hexdigest().lower() in BAD_HASHES:
            result.configure(text="Hash in this file matches known malware!", text_color="red",font = 'Arial')
            return

        data_lower = data.lower()
        if any(s in data_lower for s in BAD_STRINGS):
            result.configure(text="Warning! Dangerous code execution, one of the most dangerous labels in Unmasker.",font = 'Arial', text_color="red")
            return

        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()

            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in entry.imports:
                    if imp.name and imp.name.lower() in BAD_APIS:
                        result.configure(text="Warning! Dangerous API calls, the most dangerous label in Unmasker.",font = 'Arial', text_color="#d83d00")
                        return

            if any(s.get_entropy() > 7.0 for s in pe.sections):
                result.configure(text="The file is encrypted/packed: file is potentially dangerous.", text_color="orange")
                return
        except Exception:
            pass

        result.configure(text="Not found anything. This file seems to be clean.", text_color="green")
    def foldercheck():
        nonlocal result
        result.configure(text="Processing...")
        res = check(filedialog.askdirectory(parent = win, title = 'Choose folder to scan'))
        if res:
            result.configure(text = f'Total checked: {res[1]}, Found unsecure files: {res[0]}')

    frame = CTkFrame(win)
    frame.pack(expand=True)

    title = CTkLabel(frame, text="Unmasker Security", font=('Arial', 24))
    title.pack(pady=10)

    check_button = CTkButton(frame, text="Choose file", command=choose_file)
    check_button.pack(pady=10)

    status_db = CTkLabel(frame, text=f"Loaded hashes: {len(BAD_HASHES)}", font=('Arial', 10), text_color="gray")
    status_db.pack(pady=10)

    result = CTkLabel(frame, text="*Result will be here*", font=('Arial', 12))
    result.pack(pady=20)

    check_path = CTkButton(frame, text = 'Choose folder', command = foldercheck)
    check_path.pack(pady=10)

def clrui():
    run(r'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell /t REG_SZ /d "explorer.exe" /f')
    run(r'reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit /t REG_SZ /d "C:\Windows\system32\userinit.exe," /f')
def clrar():
    run()
def restart(process):
    run(f"taskkill /f /im {process}")
    run(f"start {process}")
def run(cmd):
    subprocess.run(cmd,shell=True)

def update():
    global processes
    processes = [p.info['name'] for p in psutil.process_iter(['name']) if p.info['name']]
    global proct
    proct.delete('all')
    i = 0
    for i in processes:
        proct.insert(END, i)
def destroy():
    if proct.get():
      run(f'taskkill /f /im {proct.get()}')
#ROOT OPTIONS

root = CTk()
root.title("ReCovery by Dimft")
root.geometry("300x680")
root.iconbitmap('icon.ico')

#FRAME

frame = CTkFrame(root,width=300,height=680)
frame.pack(pady=(15, 5))

#ELEMENTS

title = CTkLabel(frame, text = "ReCovery", font=("Arial",24))
title.pack(pady=(15, 5))

cmdentry = CTkEntry(frame, placeholder_text= 'Enter command to run here')
cmdentry.pack(pady=(15, 5))

cmd = CTkButton(frame,text='Run!', font=("Arial",12),command=lambda: run(cmdentry.get()))
cmd.pack(pady=(15, 5))

uir = CTkButton(frame,text='Restart Explorer (system UI)', font=("Arial",12),command=lambda: restart('explorer.exe'))
uir.pack(pady=(15, 5))

shellr = CTkButton(frame,text = 'Reset Shell (System UI app on start)', font=("Arial",12),command=lambda: clrui())
shellr.pack(pady=(15, 5))

winre = CTkButton(frame,text = 'Load WinRE (Recovery Menu)', font=("Arial",12),command=lambda: run('shutdown /r /o /t 0'))
winre.pack(pady=(15, 5))

mgrt = CTkLabel(frame, text= ' - SIMPLE TASK MANAGER - ', font = ('Arial', 18))
mgrt.pack(pady=(15, 5))

proct = CTkListbox(frame, font = ('Arial', 15))
proct.pack(pady=(15, 5))
update()
procup = CTkButton(frame, text = 'Update processes list', font = ('Arial', 12), command = lambda: update())
procup.pack(pady=(15, 5))

taskb = CTkButton(frame,text = 'Destroy', font=("Arial",12),command=lambda: destroy())
taskb.pack(pady=(15, 5))

unmaskerb = CTkButton(frame,text = 'Run Unmasker security (File Checker)',command=lambda:open_unmasker())
unmaskerb.pack(pady=(15, 5))
# root mainloop
root.mainloop()
