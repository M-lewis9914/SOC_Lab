from __future__ import annotations

import random

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
PARENTS = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\svchost.exe", r"C:\Windows\System32\services.exe",
           r"C:\Program Files\Microsoft VS Code\Code.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"]
PS_ARGS = [
    "-NoProfile -Command Get-Service -Name {svc}",
    "-NoProfile -ExecutionPolicy Bypass -File C:\\Scripts\\{script}.ps1",
    "-NoLogo -NoProfile -Command \"Get-ChildItem C:\\Users\\{user}\\Documents | Measure-Object\"",
    "-Command Get-Process | Sort-Object CPU -Descending | Select-Object -First 5",
    "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\\ProgramData\\Maintenance\\{script}.ps1",
    "-Command \"Get-EventLog -LogName System -Newest 20\"",
    "-NoProfile -Command Test-NetConnection -ComputerName {host} -Port 445",
    "-Command Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 50",
    "-NoProfile -Command \"Import-Module ActiveDirectory; Get-ADUser {user}\"",
    "-Command Restart-Service -Name {svc} -Force",
]
CMD_ARGS = [
    "/c dir C:\\Users\\{user}\\Downloads", "/c ipconfig /all", "/c whoami", "/c echo %PATH%",
    "/c net use Z: \\\\fileserver\\share", "/c type C:\\Scripts\\{script}.log", "/c robocopy C:\\Data D:\\Backup /E",
    "/c ping -n 2 {host}", "/c tasklist /svc", "/c gpupdate /force",
]
SVCS = ["Spooler", "W32Time", "wuauserv", "BITS", "WinRM", "Dnscache", "EventLog"]
SCRIPTS = ["backup", "cleanup_temp", "inventory", "rotate_logs", "patch_report", "disk_check"]
USERS = ["jdoe", "asmith", "bwhite", "it_admin", "kchen"]
HOSTS = ["fileserver", "dc01", "printsrv", "10.20.0.20", "intranet"]


def generate(n: int = 2000, seed: int = 7) -> list[dict]:
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        fill = dict(svc=rng.choice(SVCS), script=rng.choice(SCRIPTS), user=rng.choice(USERS), host=rng.choice(HOSTS))
        if rng.random() < 0.6:
            image, args = PS, rng.choice(PS_ARGS).format(**fill)
            cmd = f"powershell.exe {args}" if rng.random() < 0.5 else f"\"{PS}\" {args}"
        else:
            image, args = CMD, rng.choice(CMD_ARGS).format(**fill)
            cmd = f"cmd.exe {args}"
        out.append({"cmd": cmd, "image": image, "parent": rng.choice(PARENTS)})
    return out
