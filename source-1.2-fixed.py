from customtkinter import *
from CTkListbox import *
import subprocess
import ctypes
import sys
import psutil
from tkinter import filedialog
import hashlib
import pefile
import urllib.request
set_appearance_mode('system')
set_default_color_theme('blue')
if not ctypes.windll.shell32.IsUserAnAdmin():
    ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, __file__, None, 1)
    sys.exit()
processes = [p.info['name'] for p in psutil.process_iter(['name']) if p.info['name']]
BAD_HASHES = set()
try:
    url = 'https://abuse.ch'
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    raw = urllib.request.urlopen(req, timeout=10).read().decode('utf-8', errors='ignore').splitlines()
except Exception:
    pass
try:
    BAD_HASHES = {l.strip().lower() for l in raw if l.strip() if not l.startswith('#')}
except Exception:
    pass
BAD_HASHES.add('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')
BAD_APIS = {b'bitblt', b'winexec', b'getkeystate', b'openprocess', b'queueuserapc', b'resumethread', b'shellexecutea', b'shellexecutew', b'virtualallocex', b'getasynckeystate', b'setthreadcontext', b'isdebuggerpresent', b'setwindowshookexa', b'setwindowshookexw', b'createremotethread', b'urldownloadtofilea', b'urldownloadtofilew', b'writeprocessmemory', b'ntunmapviewofsection', b'ntqueryinformationprocess', b'checkremotedebuggerpresent'}
BAD_STRINGS = [b'eicar-standard-antivirus-test-file', b'powershell.exe -encodedcommand', b'-windowstyle hidden', b'-executionpolicy bypass', b'invoke-expression', b'set-mppreference -disablerealtimemonitoring', b'vssadmin.exe delete shadows', b'bcdedit /set {default} recoveryenabled no', b'wbadmin delete catalog', b'currentversion\\run', b'currentversion\\runonce', b'winlogon\\shell', b'stratum+tcp://', b'xmrig', b'login data', b'wallet.dat', b'your files are encrypted', b'.onion', b'tor2web', b'cmd.exe /c']

def open_unmasker():
    win = CTkToplevel()
    win.title('Unmasker Security')
    win.geometry('640x480')
    def choose_file():
        path = filedialog.askopenfilename(parent=win, title='Choose file', filetypes=[('All Files', '*.*')])
        if path:
            check_file(path)

    def check_file(path):
        result.configure(text='Processing...', text_color='black')
        win.update()
        with open(path, 'rb') as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest().lower() in BAD_HASHES:
            result.configure(text='Hash in this file matches known malware!', text_color='red')
            return
        data_lower = data.lower()
        if any((s in data_lower for s in BAD_STRINGS)):
            result.configure(text='Warning! Dangerous code execution, one of the most dangerous labels in Unmasker.', text_color='red')
            return
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()
            for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
                for imp in entry.imports:
                    if not imp.name:
                        continue
                    if not imp.name.lower() in BAD_APIS:
                        continue
                    result.configure(text='Warning! Dangerous API calls, the most dangerous label in Unmasker.', text_color='#d83d00')
                    None
                    return
            if any((s.get_entropy() > 7.0 for s in pe.sections)):
                result.configure(text='The file is encrypted/packed: file is potentially dangerous.', text_color='orange')
                return
        except Exception:
            pass
        result.configure(text='Not found anything. This file seems to be clean.', text_color='green')

    frame = CTkFrame(win)
    frame.pack(expand=True)
    title = CTkLabel(frame, text='Unmasker Security', font=('Times New Roman', 24))
    title.pack(pady=10)
    check_button = CTkButton(frame, text='Choose file', command=choose_file)
    check_button.pack(pady=10)
    status_db = CTkLabel(frame, text=f'Loaded hashes: {len(BAD_HASHES)}', font=('Times New Roman', 10), text_color='gray')
    status_db.pack(pady=(15, 5))
    result = CTkLabel(frame, text='*Result will be here*', font=('Times New Roman', 12), wraplength=550)
    result.pack(pady=20)

def clrui():
    run('reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Shell /t REG_SZ /d "explorer.exe" /f')
    run('reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Userinit /t REG_SZ /d "C:\\Windows\\system32\\userinit.exe," /f')

def clrar():
    run()

def restart(process):
    run(f'taskkill /f /im {process}')
    run(f'start {process}')

def run(cmd):
    subprocess.run(cmd, shell=True)

def update():
    global processes
    processes = [p.info['name'] for p in psutil.process_iter(['name']) if p.info['name']]
    proct.delete('all')
    i = 0
    for i in processes:
        proct.insert(END, i)

def destroy():
    if proct.get():
        run(f'taskkill /f /im {proct.get()}')

root = CTk()
root.title('ReCovery by Dimft')
root.geometry('300x680')
frame = CTkFrame(root, width=300, height=680)
frame.pack(pady=(15, 5))
title = CTkLabel(frame, text='ReCovery', text_color='black', font=('Arial', 24))
title.pack(pady=(15, 5))
cmdentry = CTkEntry(frame, placeholder_text='Enter command to run here')
cmdentry.pack(pady=(15, 5))
cmd = CTkButton(frame, text='Run!', text_color='black', font=('Arial', 12), command=(lambda: run(cmdentry.get())))
cmd.pack(pady=(15, 5))
uir = CTkButton(frame, text='Restart Explorer (system UI)', text_color='black', font=('Arial', 12), command=(lambda: restart('explorer.exe')))
uir.pack(pady=(15, 5))
shellr = CTkButton(frame, text='Reset Shell (System UI app on start)', text_color='black', font=('Arial', 12), command=(lambda: clrui()))
shellr.pack(pady=(15, 5))
winre = CTkButton(frame, text='Load WinRE (Recovery Menu)', text_color='black', font=('Arial', 12), command=(lambda: run('shutdown /r /o /t 0')))
winre.pack(pady=(15, 5))
mgrt = CTkLabel(frame, text=' - SIMPLE TASK MANAGER - ', font=('Arial', 18), text_color='black')
mgrt.pack(pady=(15, 5))
proct = CTkListbox(frame, font=('Arial', 8))
proct.pack(pady=(15, 5))
update()
procup = CTkButton(frame, text='Update processes list', font=('Arial', 12), command=(lambda: update()))
procup.pack(pady=(15, 5))
taskb = CTkButton(frame, text='Destroy', text_color='black', font=('Arial', 12), command=(lambda: destroy()))
taskb.pack(pady=(15, 5))
unmaskerb = CTkButton(frame, text='Run Unmasker security (File Checker)', command=(lambda: open_unmasker()))
unmaskerb.pack(pady=(15, 5))
root.mainloop()
