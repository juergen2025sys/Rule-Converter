# -*- coding: utf-8 -*-
"""Normal activity, made up from typical home and office computers and small Linux servers. A rule that matches one of these events is too broad."""
import ipaddress, re

S32, PF, PF86, U = "C:\\Windows\\System32\\", "C:\\Program Files\\", "C:\\Program Files (x86)\\", "C:\\Users\\user\\"
PS, CMD, SVC, EXPLORER = S32 + "WindowsPowerShell\\v1.0\\powershell.exe", S32 + "cmd.exe", S32 + "svchost.exe", "C:\\Windows\\explorer.exe"
OFFICE = PF + "Microsoft Office\\root\\Office16\\"


def _start(image, line, parent, parent_line=""):
    return {"process.executable": image, "process.command_line": line, "process.parent.executable": parent, "process.parent.command_line": parent_line or parent, "process.working_directory": U,
            "process.pe.original_file_name": image.rsplit("\\", 1)[-1], "process.pid": 4711}


EVENTS = {
    "process_creation": [
        _start(PS, "powershell.exe", EXPLORER), _start(PS, 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\Tools\\backup.ps1"', EXPLORER),
        _start(PS, "powershell.exe -NoProfile -NonInteractive -Command Get-Process", PF + "nodejs\\node.exe"), _start(PS, "powershell.exe -ExecutionPolicy Bypass -File C:\\Scripts\\update.ps1", SVC, SVC + " -k netsvcs -p -s Schedule"),
        _start(PS, "powershell.exe -Command Invoke-WebRequest https://example.com/setup.zip -OutFile setup.zip", CMD), _start(CMD, "cmd.exe", EXPLORER), _start(CMD, 'cmd.exe /c "npm run build"', PF + "nodejs\\node.exe"),
        _start(CMD, 'cmd.exe /d /s /c "code --version"', U + "AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"), _start(CMD, 'cmd.exe /c "C:\\Tools\\start.bat"', EXPLORER),
        _start(S32 + "conhost.exe", S32 + "conhost.exe 0xffffffff -ForceV1", CMD), _start(SVC, SVC + " -k netsvcs -p -s Schedule", S32 + "services.exe"), _start(SVC, SVC + " -k LocalServiceNetworkRestricted -p", S32 + "services.exe"),
        _start(S32 + "rundll32.exe", "rundll32.exe shell32.dll,Control_RunDLL desk.cpl", EXPLORER), _start(S32 + "rundll32.exe", S32 + "rundll32.exe C:\\Windows\\System32\\shell32.dll,SHCreateLocalServerRunDll {c82192ee-6cb5-4bc0-9ef0-fb818773790a} -Embedding", SVC),
        _start(S32 + "msiexec.exe", 'msiexec.exe /i "C:\\Users\\user\\Downloads\\7z2600-x64.msi"', EXPLORER), _start(S32 + "msiexec.exe", S32 + "msiexec.exe /V", S32 + "services.exe"),
        _start(S32 + "schtasks.exe", 'schtasks.exe /query /tn "Backup"', CMD), _start(S32 + "schtasks.exe", 'schtasks /Create /TN "Updater" /XML "C:\\Program Files\\App\\task.xml" /F', PF + "App\\setup.exe"),
        _start(S32 + "reg.exe", "reg.exe query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid", PF + "App\\App.exe"), _start(S32 + "reg.exe", 'reg add "HKCU\\Software\\App" /v Path /d "C:\\App" /f', CMD),
        _start(S32 + "sc.exe", "sc.exe query wuauserv", CMD), _start(S32 + "net.exe", "net use", CMD), _start(S32 + "netsh.exe", "netsh wlan show interfaces", CMD), _start(S32 + "tasklist.exe", 'tasklist /FI "IMAGENAME eq app.exe"', CMD),
        _start(S32 + "taskkill.exe", "taskkill /F /IM app.exe", CMD), _start(S32 + "wbem\\WMIC.exe", "wmic cpu get name", CMD), _start(S32 + "curl.exe", "curl.exe -L -o setup.zip https://example.com/setup.zip", CMD),
        _start(S32 + "regsvr32.exe", 'regsvr32.exe /s "C:\\Program Files\\App\\shell.dll"', PF + "App\\setup.exe"), _start(S32 + "WerFault.exe", S32 + "WerFault.exe -u -p 4711 -s 1200", PF + "Game\\game.exe"),
        _start(S32 + "taskhostw.exe", "taskhostw.exe", SVC, SVC + " -k netsvcs -p -s Schedule"), _start(S32 + "wbem\\WmiPrvSE.exe", S32 + "wbem\\wmiprvse.exe -secured -Embedding", SVC, SVC + " -k DcomLaunch -p"),
        _start(S32 + "dllhost.exe", S32 + "DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}", SVC, SVC + " -k DcomLaunch -p"), _start(S32 + "notepad.exe", "notepad.exe C:\\Users\\user\\Documents\\notes.txt", EXPLORER),
        _start(OFFICE + "WINWORD.EXE", '"WINWORD.EXE" /n "C:\\Users\\user\\Documents\\letter.docx"', EXPLORER), _start(S32 + "splwow64.exe", "splwow64.exe 12288", OFFICE + "WINWORD.EXE"),
        _start(PF86 + "Microsoft\\Edge\\Application\\msedge.exe", "msedge.exe https://example.com", OFFICE + "OUTLOOK.EXE"), _start(PF + "Google\\Chrome\\Application\\chrome.exe", "chrome.exe --type=renderer --lang=en", PF + "Google\\Chrome\\Application\\chrome.exe"),
        _start(U + "AppData\\Local\\Discord\\Update.exe", "Update.exe --processStart Discord.exe", EXPLORER), _start(U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe", "Discord.exe --type=gpu-process", U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe"),
        _start(U + "Downloads\\setup.exe", '"C:\\Users\\user\\Downloads\\setup.exe"', EXPLORER), _start(U + "AppData\\Local\\Temp\\is-AB12C.tmp\\setup.tmp", '"setup.tmp" /SL5="$50A2C,1200,800,C:\\Users\\user\\Downloads\\setup.exe"', U + "Downloads\\setup.exe"),
        _start(PF + "WinRAR\\WinRAR.exe", '"WinRAR.exe" x -iext "C:\\Users\\user\\Downloads\\pictures.rar" C:\\Users\\user\\Downloads\\', EXPLORER), _start(PF + "7-Zip\\7zG.exe", '"7zG.exe" x -o"C:\\Users\\user\\Downloads\\" -spe -an', EXPLORER),
        _start(U + "AppData\\Local\\Programs\\Python\\Python314\\python.exe", "python.exe script.py", CMD), _start(PF + "Git\\cmd\\git.exe", "git.exe clone https://github.com/example/example.git", CMD),
        _start(S32 + "wscript.exe", '"wscript.exe" "C:\\Program Files\\App\\start.vbs"', EXPLORER), _start(S32 + "CompatTelRunner.exe", S32 + "compattelrunner.exe -m:aeinv.dll -f:UpdateSoftwareInventoryW invsvc", SVC),
        _start(PF86 + "Steam\\steam.exe", '"steam.exe" -silent', EXPLORER), _start(S32 + "consent.exe", "consent.exe 1234 300 0000012345", SVC), _start(S32 + "certutil.exe", "certutil.exe -hashfile setup.exe SHA256", CMD),
        _start(U + "AppData\\Local\\Temp\\app\\setup.exe", "setup.exe -Path C:\\App --port 8080", U + "Downloads\\setup.exe"), _start(S32 + "net.exe", "net stop AppService", CMD),
        _start(S32 + "ipconfig.exe", "ipconfig /all", CMD), _start(S32 + "PING.EXE", "ping -n 3 127.0.0.1", CMD), _start(S32 + "whoami.exe", "whoami", CMD), _start(S32 + "systeminfo.exe", "systeminfo", CMD)],
    "network_connection": [
        dict({"process.executable": p, "destination.ip": ip, "destination.port": port, "source.ip": "192.168.1.20", "source.port": 51234, "network.transport": "tcp", "network.direction": "egress", "process.pid": 4711}, **({"destination.domain": h} if h else {}))
        for p, ip, port, h in ((PS, "140.82.121.4", 443, "github.com"), (PS, "192.168.1.1", 80, ""), (CMD, "93.184.215.14", 443, ""), (SVC, "13.107.4.50", 80, ""), (SVC, "8.8.8.8", 53, ""), (S32 + "curl.exe", "140.82.121.4", 443, ""),
                               (S32 + "rundll32.exe", "13.107.4.50", 443, ""), (S32 + "msiexec.exe", "13.107.4.50", 443, ""), (EXPLORER, "13.107.4.50", 443, ""), (OFFICE + "OUTLOOK.EXE", "52.98.1.1", 443, ""), (OFFICE + "OUTLOOK.EXE", "212.227.17.170", 993, ""),
                               (OFFICE + "WINWORD.EXE", "52.109.8.1", 443, ""), (PF + "Mozilla Firefox\\firefox.exe", "93.184.215.14", 8080, ""), (U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe", "162.159.130.234", 443, "discord.com"),
                               (U + "Downloads\\setup.exe", "93.184.215.14", 443, ""), (PF + "Git\\usr\\bin\\ssh.exe", "140.82.121.4", 22, ""), (S32 + "mstsc.exe", "192.168.1.5", 3389, ""), (U + "AppData\\Local\\Programs\\Python\\Python314\\python.exe", "151.101.0.223", 443, "pypi.org"))],
    "file_event": [
        {"process.executable": p, "file.path": f, "process.pid": 4711}
        for p, f in ((EXPLORER, U + "Desktop\\new.txt"), (PF + "Google\\Chrome\\Application\\chrome.exe", U + "Downloads\\setup.exe"), (PF + "Mozilla Firefox\\firefox.exe", U + "Downloads\\tool.zip"), (PF + "WinRAR\\WinRAR.exe", U + "Downloads\\app\\app.exe"),
                     (PF + "7-Zip\\7zG.exe", U + "Downloads\\app\\plugin.dll"), (PS, U + "AppData\\Local\\Temp\\__PSScriptPolicyTest_abcd1234.xyz.ps1"), (PS, U + "Documents\\report.csv"), (CMD, "C:\\Tools\\output.log"), (SVC, "C:\\Windows\\Prefetch\\APP.EXE-12345678.pf"),
                     (SVC, S32 + "Tasks\\Backup"), (S32 + "msiexec.exe", PF + "App\\App.exe"), (S32 + "msiexec.exe", S32 + "drivers\\app.sys"), (U + "Downloads\\setup.exe", U + "AppData\\Local\\Temp\\nsa1234.tmp\\System.dll"),
                     (U + "AppData\\Local\\Discord\\Update.exe", U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe"), (OFFICE + "WINWORD.EXE", U + "Documents\\~$letter.docx"), (OFFICE + "OUTLOOK.EXE", U + "AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\AB12\\invoice.pdf"),
                     (PF + "Google\\Chrome\\Application\\chrome.exe", U + "AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies"), (PF + "Mozilla Firefox\\firefox.exe", U + "AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\a.default\\cookies.sqlite"),
                     (U + "AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", U + "source\\app\\AGENTS.md"), (PF + "nodejs\\node.exe", U + "source\\app\\node_modules\\a\\index.js"), (S32 + "dllhost.exe", PF + "App\\settings.json"),
                     (EXPLORER, U + "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\App.lnk"), (U + "AppData\\Local\\Programs\\Python\\Python314\\python.exe", U + "source\\app\\result.json"))],
    "image_load": [
        {"process.executable": p, "file.path": f, "file.code_signature.valid": s, "file.code_signature.status": t, "file.code_signature.subject_name": n, "process.pid": 4711}
        for p, f, s, t, n in ((EXPLORER, S32 + "shell32.dll", True, "Valid", "Microsoft Windows"), (S32 + "rundll32.exe", S32 + "shell32.dll", True, "Valid", "Microsoft Windows"), (PS, S32 + "amsi.dll", True, "Valid", "Microsoft Windows"),
                              (PF + "App\\App.exe", PF + "App\\plugin.dll", False, "Unavailable", ""), (U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe", U + "AppData\\Local\\Discord\\app-1.0.9\\ffmpeg.dll", True, "Valid", "Discord Inc."),
                              (U + "Downloads\\setup.exe", U + "AppData\\Local\\Temp\\nsa1234.tmp\\System.dll", False, "Unavailable", ""), (SVC, S32 + "winhttp.dll", True, "Valid", "Microsoft Windows"), (OFFICE + "WINWORD.EXE", S32 + "wbem\\wbemprox.dll", True, "Valid", "Microsoft Windows"),
                              ("D:\\Games\\Game\\game.exe", "D:\\Games\\Game\\version.dll", False, "Unavailable", ""), (U + "AppData\\Local\\Programs\\Python\\Python314\\python.exe", U + "AppData\\Local\\Programs\\Python\\Python314\\DLLs\\_ssl.pyd", True, "Valid", "Python Software Foundation"))],
    "driver_load": [
        {"file.path": f, "file.code_signature.valid": s, "file.code_signature.status": t, "file.code_signature.subject_name": n}
        for f, s, t, n in ((S32 + "drivers\\tcpip.sys", True, "Valid", "Microsoft Windows"), (S32 + "DriverStore\\FileRepository\\nv_dispi.inf_amd64_1\\nvlddmkm.sys", True, "Valid", "NVIDIA Corporation"),
                           ("C:\\ProgramData\\Microsoft\\Windows Defender\\Definition Updates\\{AB12}\\MpKslDrv.sys", True, "Valid", "Microsoft Windows"), ("C:\\Windows\\Temp\\cpuz_driver.sys", True, "Valid", "CPUID"),
                           (U + "AppData\\Local\\Temp\\HWiNFO64A.sys", True, "Valid", "Martin Malik - REALiX"), (PF + "EasyAntiCheat\\EasyAntiCheat.sys", True, "Valid", "Epic Games Inc."), (S32 + "drivers\\old.sys", True, "Expired", "Old Vendor"))],
    "process_access": [
        {"process.executable": p, "file.path": S32 + "lsass.exe", "event.reason": a}
        for p in (SVC, S32 + "wbem\\WmiPrvSE.exe", S32 + "Taskmgr.exe", PF + "App\\App.exe", U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe") for a in ("0x1000", "0x1400", "0x101000", "0x1478")]
        + [{"process.executable": EXPLORER, "file.path": PF + "App\\App.exe", "event.reason": "0x1fffff"}, {"process.executable": PF + "Google\\Chrome\\Application\\chrome.exe", "file.path": PF + "Google\\Chrome\\Application\\chrome.exe", "event.reason": "0x1fffff"}],
    "registry_set": [
        {"process.executable": p, "registry.path": k, "registry.data.strings": v, "process.pid": 4711}
        for p, k, v in ((EXPLORER, "HKU\\S-1-5-21\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\MRUListEx", "Binary Data"), (U + "AppData\\Local\\Discord\\Update.exe", "HKU\\S-1-5-21\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Discord", U + "AppData\\Local\\Discord\\Update.exe --processStart Discord.exe"),
                        (PF86 + "Steam\\steam.exe", "HKU\\S-1-5-21\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Steam", '"C:\\Program Files (x86)\\Steam\\steam.exe" -silent'), (S32 + "services.exe", "HKLM\\System\\CurrentControlSet\\Services\\App\\ImagePath", '"C:\\Program Files\\App\\service.exe"'),
                        (S32 + "services.exe", "HKLM\\System\\CurrentControlSet\\Services\\App\\Start", "DWORD (0x00000002)"), (S32 + "msiexec.exe", "HKLM\\SOFTWARE\\Classes\\CLSID\\{AB12}\\InprocServer32\\(Default)", PF + "App\\shell.dll"), (SVC, "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{AB12}\\Path", "\\Backup"),
                        (OFFICE + "WINWORD.EXE", "HKU\\S-1-5-21\\SOFTWARE\\Microsoft\\Office\\16.0\\Word\\Security\\Trusted Documents\\TrustRecords\\letter.docx", "Binary Data"), (S32 + "reg.exe", "HKU\\S-1-5-21\\SOFTWARE\\App\\Path", "C:\\App"))],
    "security": [dict({"event.code": c, "user.name": "user", "user.target.name": t, "source.ip": "127.0.0.1", "process.executable": S32 + "services.exe"}) for c, t in (
        ("4624", "user"), ("4624", "SYSTEM"), ("4625", "user"), ("4634", "user"), ("4648", "user"), ("4672", "SYSTEM"), ("4688", "user"), ("4697", "SYSTEM"), ("4698", "user"), ("4702", "user"), ("4720", "app"), ("4728", "None"), ("4732", "Users"), ("4738", "user"), ("4798", "user"), ("4799", "Administrators"), ("5140", "user"), ("5156", "user"), ("7045", "SYSTEM"))],
    "windefend": [{"event.code": c} for c in ("1000", "1001", "1002", "1013", "1150", "1151", "2000", "2001", "2010", "5000", "5001", "5004", "5007")],
    "dns_query": [{"process.executable": p, "dns.question.name": n, "process.pid": 4711} for p, n in ((SVC, "ctldl.windowsupdate.com"), (PS, "github.com"), (PF + "Google\\Chrome\\Application\\chrome.exe", "www.example.com"), (U + "AppData\\Local\\Discord\\app-1.0.9\\Discord.exe", "discord.com"), (PF + "App\\App.exe", "raw.githubusercontent.com"), (PF + "Mozilla Firefox\\firefox.exe", "api.telegram.org"))],
    "pipe_created": [{"process.executable": p, "file.name": n, "process.pid": 4711} for p, n in ((PF + "Google\\Chrome\\Application\\chrome.exe", "\\mojo.4711.1234.56789"), (PS, "\\PSHost.133.4711.DefaultAppDomain.powershell"), (SVC, "\\wkssvc"), (S32 + "lsass.exe", "\\lsass"), ("System", "\\srvsvc"))],
    "create_remote_thread": [{"process.executable": p, "file.path": t} for p, t in ((S32 + "csrss.exe", CMD), (S32 + "wbem\\WmiPrvSE.exe", PF + "App\\App.exe"), (PF + "Microsoft Visual Studio\\devenv.exe", U + "source\\app\\app.exe"))],
    "file_delete": [{"process.executable": p, "file.path": f, "process.pid": 4711} for p, f in ((EXPLORER, U + "Downloads\\setup.exe"), (U + "Downloads\\setup.exe", U + "AppData\\Local\\Temp\\nsa1234.tmp\\System.dll"), (PS, U + "AppData\\Local\\Temp\\__PSScriptPolicyTest_abcd1234.xyz.ps1"), (CMD, "C:\\Tools\\old.log"))],
    "process_termination": [{"process.executable": p, "process.pid": 4711} for p in (PS, CMD, S32 + "conhost.exe", PF + "Windows Defender\\MsMpEng.exe", PF + "App\\App.exe")],
}
# normal programs on a Linux server
LINUX = [{"process.executable": p, "process.command_line": c, "process.working_directory": w} for p, c, w in (
    ("/usr/bin/bash", "-bash", "/root"), ("/usr/bin/bash", "bash", "/home/user"), ("/usr/bin/bash", "/bin/bash /usr/local/bin/backup.sh", "/root"), ("/usr/bin/dash", "sh -c run-parts --report /etc/cron.hourly", "/"), ("/usr/bin/dash", "/bin/sh -c /usr/bin/test -x /usr/sbin/anacron", "/"),
    ("/usr/bin/sudo", "sudo apt update", "/home/user"), ("/usr/bin/sudo", "sudo -i", "/home/user"), ("/usr/bin/su", "su -", "/home/user"), ("/usr/bin/apt-get", "apt-get install -y curl", "/root"), ("/usr/bin/dpkg", "dpkg -i package.deb", "/root"),
    ("/usr/bin/curl", "curl -fsSL https://example.com/install.sh -o install.sh", "/root"), ("/usr/bin/curl", "curl -s http://127.0.0.1:8080/health", "/"), ("/usr/bin/wget", "wget https://example.com/file.tar.gz", "/tmp"), ("/usr/bin/git", "git pull", "/opt/app"),
    ("/usr/bin/python3.12", "/usr/bin/python3 /opt/app/main.py", "/opt/app"), ("/usr/bin/python3.12", "python3 -c import json", "/root"), ("/usr/bin/perl", "/usr/bin/perl /usr/bin/pveproxy start", "/"), ("/usr/bin/node", "node server.js", "/opt/app"),
    ("/usr/bin/systemctl", "systemctl restart nginx", "/root"), ("/usr/bin/systemctl", "systemctl daemon-reload", "/root"), ("/usr/bin/systemctl", "systemctl enable --now app.service", "/root"), ("/usr/bin/systemctl", "systemctl stop app.service", "/root"), ("/usr/bin/journalctl", "journalctl -u nginx --since today", "/root"),
    ("/usr/sbin/cron", "/usr/sbin/CRON -f", "/"), ("/usr/bin/crontab", "crontab -l", "/root"), ("/usr/sbin/sshd", "sshd: user [priv]", "/"), ("/usr/bin/ssh", "ssh user@192.168.1.5", "/home/user"), ("/usr/bin/scp", "scp file.txt user@192.168.1.5:/tmp/", "/home/user"), ("/usr/bin/rsync", "rsync -a /srv/ /backup/", "/root"),
    ("/usr/bin/cat", "cat /etc/os-release", "/root"), ("/usr/bin/cat", "cat /etc/passwd", "/root"), ("/usr/bin/grep", "grep -r error /var/log", "/root"), ("/usr/bin/find", "find /var/log -name *.gz -mtime +30 -delete", "/root"), ("/usr/bin/ls", "ls -la /tmp", "/root"), ("/usr/bin/rm", "rm -rf /tmp/build", "/tmp"), ("/usr/bin/rm", "rm -f /var/log/app.log.1", "/"),
    ("/usr/bin/chmod", "chmod +x install.sh", "/root"), ("/usr/bin/chmod", "chmod 755 /usr/local/bin/tool", "/root"), ("/usr/bin/chown", "chown -R www-data:www-data /var/www", "/root"), ("/usr/bin/tar", "tar czf /backup/etc.tar.gz /etc", "/root"), ("/usr/bin/cp", "cp /etc/hosts /etc/hosts.bak", "/root"), ("/usr/bin/base64", "base64 logo.png", "/home/user"),
    ("/usr/bin/ps", "ps aux", "/root"), ("/usr/bin/id", "id -u", "/root"), ("/usr/bin/whoami", "whoami", "/root"), ("/usr/bin/uname", "uname -a", "/root"), ("/usr/bin/hostname", "hostname -f", "/root"), ("/usr/bin/ss", "ss -tlnp", "/root"), ("/usr/bin/ip", "ip addr show", "/root"), ("/usr/bin/kill", "kill 4711", "/root"), ("/usr/bin/pkill", "pkill -HUP nginx", "/root"),
    ("/usr/sbin/iptables", "iptables -L -n", "/root"), ("/usr/bin/docker", "docker ps", "/root"), ("/usr/bin/docker", "docker run -d --name web nginx", "/root"), ("/usr/bin/mount", "mount -a", "/root"), ("/usr/bin/lsmod", "lsmod", "/root"), ("/usr/sbin/modprobe", "/sbin/modprobe br_netfilter", "/"), ("/usr/bin/vim.basic", "vim /etc/ssh/sshd_config", "/root"), ("/usr/bin/nano", "nano /etc/crontab", "/root"),
    ("/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf", "/"), ("/usr/sbin/useradd", "useradd -m user", "/root"), ("/usr/bin/passwd", "passwd user", "/root"), ("/usr/bin/tail", "tail -f /var/log/syslog", "/root"), ("/usr/bin/sed", "sed -i s/a/b/ config.txt", "/root"), ("/usr/bin/awk", "awk {print $1} file.txt", "/root"), ("/usr/bin/nc.openbsd", "nc -zv 192.168.1.5 22", "/root"), ("/tmp/install.sh", "./install.sh", "/tmp"))]
# many programs start others with two spaces after the name; a rule that looks for a space and a special character would match all of them
EVENTS["process_creation"] += [dict(e, **{"process.command_line": e["process.command_line"].replace(" ", "  ")}) for e in EVENTS["process_creation"] if " " in e["process.command_line"]]
SAME = {"registry_event": "registry_set", "registry_add": "registry_set", "file_executable_detected": "file_event", "file_change": "file_event"}


def _value(event, key, want):
    field, _, how = key.partition("|"); have = event.get(field)
    if how == "exists": return (have is not None) == bool(want)
    if have is None: return field == "event.code"           # events here have the right ID, so a rule that also asks for it is not hidden by that
    for v in want if isinstance(want, list) else [want]:
        if how == "re":
            if re.fullmatch(v, str(have), re.S): return True
        elif how == "cidr":
            if ipaddress.ip_address(have) in ipaddress.ip_network(v, strict=False): return True
        elif str(v).lower() == str(have).lower(): return True
    return False


def holds(node, event):
    """Evaluates a converted condition on one event"""
    kind = node[0]
    if kind == "sel": return all(_value(event, k, v) for k, v in node[1].items())
    if kind == "not": return not holds(node[1], event)
    if kind == "and": return all(holds(x, event) for x in node[1])
    if kind == "or": return any(holds(x, event) for x in node[1])
    return kind == "true"


def matches(category, node, linux=False): return any(holds(node, e) for e in (LINUX if linux else EVENTS.get(SAME.get(category, category), [])))
