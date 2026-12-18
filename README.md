# IKB21403 Vulnerability Analysis: Chapter 5, Enumeration

**Student name:** Muhammad Haziq Bin Idrus

**Student ID:** 52215251642

**Date:** 18 December 2026

## 1. Lab Environment

| Item | Details |
|---|---|
| Hypervisor | Oracle VirtualBox |
| Victim | Metasploitable 2, Linux 2.6.24-16-server (Ubuntu 8.04 base), IP 192.168.56.102 |
| Attacker 1 | Windows 10 host, Host-only adapter IP 192.168.56.1 (Command Prompt, Zenmap/Nmap, Telnet client) |
| Attacker 2 | Ubuntu 24.04.1 VM, IP 192.168.56.104 (dig, rpcinfo, showmount, smbclient, nc) |
| Network | Host-only adapter (lab traffic); NAT adapter on the Ubuntu VM for package downloads |
| Tools | Nmap 7.98/7.992, nbtstat, nc, ftp, Telnet, ping, dig, rpcinfo, showmount, smbclient |

Connectivity was confirmed from both attackers. The Ubuntu VM's address is shown below.

**Screenshots:**

![screenshot](images/03_ping_ttl.png)

![screenshot](images/13_ubuntu_ping_victim.png)

![screenshot](images/14_ubuntu_ip_address.png)

**Note on tools:** The enum4linux package was not available in the Ubuntu 24.04 repositories used by this VM, so Challenge 12 was replaced with Challenge 1 (NetBIOS enumeration).

## 2. Methodology

1. Confirmed connectivity between the attacker and victim with ping (Challenge 5 TTL check).
2. Ran a fast port scan (`nmap -F`) to identify open TCP services.
3. Ran version detection (`nmap -sV`) and OS detection (`nmap -O`).
4. Ran service-specific checks for the services found: FTP, SMTP, SMB, NFS, RPC, NetBIOS.
5. Recorded the actual output for each command, then interpreted it and noted the security risk and mitigation.

Several results differed from the handout's "expected output," which is normal. The report records the real results.

## 3. Challenge Write-ups

### Challenge 1: NetBIOS Enumeration (replaces Challenge 12)

**Command:** `nbtstat -a 192.168.56.102`

**Screenshot:**

![screenshot](images/10_nbtstat.png)

**Result:**

| Name | Suffix | Type | Meaning |
|---|---|---|---|
| METASPLOITABLE | `<00>` | UNIQUE | Workstation/hostname |
| METASPLOITABLE | `<03>` | UNIQUE | Messenger service |
| METASPLOITABLE | `<20>` | UNIQUE | File server service (SMB) |
| `__MSBROWSE__` | `<01>` | GROUP | Master browser |
| WORKGROUP | `<00>` | GROUP | Workgroup name |
| WORKGROUP | `<1D>` | UNIQUE | Master browser for the workgroup |
| WORKGROUP | `<1E>` | GROUP | Browser election service |

**Interpretation:** The host name and workgroup are visible to anyone on the network. The `<20>` entry confirms file sharing is active.

**Risk and mitigation:** Block NetBIOS ports (137–139) and SMB (445) from untrusted networks, and disable NetBIOS over TCP/IP where it's not needed.

### Challenge 2: Fast Nmap Scan

**Command:** `nmap -F 192.168.56.102`

**Screenshot:**

![screenshot](images/01_nmap_fast_scan.png)

**Result:** 18 open TCP ports were found out of the 100 that `-F` checks: 21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 and 445 (netbios-ssn/microsoft-ds), 513 (login), 514 (shell), 2049 (nfs), 2121 (ccproxy-ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11), 8009 (ajp13).

**Interpretation:** The host exposes a large number of services, many of them legacy or unencrypted. Telnet, rlogin/rsh (513/514), and VNC are the most concerning because they transmit data or access in ways that are easy to abuse.

**Risk and mitigation:** Reduce the attack surface by closing unused ports with a host firewall, and replace legacy services with encrypted alternatives (SSH instead of Telnet and rsh).

### Challenge 2 (follow-up): Version Detection

**Command:** `nmap -sV 192.168.56.102`

**Screenshot:**

![screenshot](images/02_nmap_version_detection.png)

**Result (selected):**

| Port | Service | Version |
|---|---|---|
| 21 | ftp | vsftpd 2.3.4 |
| 22 | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 139, 445 | netbios-ssn | Samba smbd 3.X–4.X (workgroup WORKGROUP) |
| 3306 | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432 | postgresql | PostgreSQL DB 8.3.0–8.3.7 |
| 8180 | http | Apache Tomcat/Coyote JSP engine 1.1 |

**Interpretation:** Many services run outdated and unsupported versions. Several (vsftpd 2.3.4, Samba 3.x, PostgreSQL 8.3) are old enough to have publicly documented vulnerabilities.

**Risk and mitigation:** Update each service to a supported version, and track versions against vendor security advisories.

**Other observations (not exploited):** The scan also found a service named "Metasploitable root shell" on port 1524 (bindshell), an IRC daemon (UnrealIRCd) on port 6667, and Java RMI on port 1099. These are deliberately exposed in this lab and are a serious risk in any real system. They were noted but not tested, since the lab scope covers enumeration only.

### Challenge 5: TTL OS Fingerprinting

**Command:** `ping -n 1 192.168.56.102`

**Screenshot:**

![screenshot](images/03_ping_ttl.png)

**Result:** `Reply from 192.168.56.102: bytes=32 time<1ms TTL=64`

**Interpretation:** A TTL of 64 is the default for Linux and Unix systems, which matches the Nmap OS result.

**Risk and mitigation:** TTL is a weak fingerprinting method, since its value can be changed. It's useful only as a quick hint, which is why Challenge 17 confirmed the result.

### Challenge 7: SMTP VRFY / EXPN

**Command:** `nc 192.168.56.102 25`, then `VRFY root` and `EXPN admin`

**Screenshot:**

![screenshot](images/09_smtp_vrfy_expn.png)

**Result:**
```
220 metasploitable.localdomain ESMTP Postfix (Ubuntu)
VRFY root
252 2.0.0 root
EXPN admin
502 5.5.2 Error: command not recognized
```

**Interpretation:** VRFY returned `252`, which means the server accepts the name without confirming it exists. EXPN is disabled. Because the server doesn't reject unknown users outright, it can't be relied on to confirm that `root` exists, but it still gives an attacker a way to probe for names.

**Risk and mitigation:** Disable VRFY and EXPN in Postfix (`disable_vrfy_command = yes`), and limit the banner details shown to clients.

### Challenge 9: FTP Banner

**Command:** `telnet 192.168.56.102 21`

**Screenshot:**

![screenshot](images/05_ftp_banner_telnet.png)

**Result:** `220 (vsFTPd 2.3.4)`

**Interpretation:** The banner shows vsftpd 2.3.4, an old release widely known to have shipped with a backdoor in its source code in 2011.

**Risk and mitigation:** Upgrade to a current vsftpd release and verify the download's integrity against the vendor's signature.

### Challenge 10: Anonymous FTP Login

**Command:** `ftp 192.168.56.102`, username `anonymous`

**Screenshot:**

![screenshot](images/06_anonymous_ftp.png)

**Result:** `230 Login successful`. The `ls` command returned `226 Directory send OK` but no visible files.

**Interpretation:** Anonymous access is enabled. No files were visible in the listing, but the account can still connect and read whatever the server allows.

**Risk and mitigation:** Disable anonymous FTP (`anonymous_enable=NO` in vsftpd.conf) unless it's needed for public file distribution.

### Challenge 11: SMB NSE Enumeration

**Commands:**
```
nmap --script smb-os-discovery -p445 192.168.56.102
nmap --script smb-enum-users -p445 192.168.56.102
```

**Screenshots:**

![screenshot](images/07_smb_os_discovery.png)

![screenshot](images/08_smb_enum_users.png)

**Result:**
- `smb-os-discovery`: OS Unix (Samba 3.0.20-Debian), computer name `metasploitable`, domain `localdomain`, FQDN `metasploitable.localdomain`.
- `smb-enum-users`: no users returned. The scan ran for about 33 minutes before finishing.

**Interpretation:** The SMB service reveals the exact Samba version and the host's naming details without authentication. The user enumeration returned nothing, which suggests the server doesn't expose user accounts to unauthenticated clients.

**Risk and mitigation:** Restrict SMB to trusted networks, hide version information where possible, and keep Samba updated.

### Challenge 13: NFS Exports

**Command:** `showmount -e 192.168.56.102`

**Screenshot:**

![screenshot](images/11_showmount_nfs.png)

**Result:** `/ *`

**Interpretation:** The server exports its root filesystem (`/`) to every client (`*`). Any host on the network could mount the entire filesystem, which exposes configuration files, password hashes, and other sensitive data.

**Risk and mitigation:** Never export `/`. Export only the directories that are needed, limit them to specific hosts (for example, `/srv/share 192.168.56.0/24(ro)`), and use read-only access where possible.

### Challenge 17: OS Detection

**Command:** `nmap -O 192.168.56.102`

**Screenshot:**

![screenshot](images/04_nmap_os_detection.png)

**Result:** Nmap reported device type general purpose, running Linux 2.6.X, OS details Linux 2.6.9 to 2.6.33, at a network distance of 1 hop. Nmap did not report an accuracy percentage for this match.

**Interpretation:** The OS guess agrees with the TTL result (64) and the Linux service mix found in Challenges 2 and 16.

**Risk and mitigation:** OS detection relies on how the TCP/IP stack responds to probes. Filter unsolicited probes at the firewall and keep the kernel updated so the OS version is less useful to an attacker.

### Challenge 19: RPC Info

**Command:** `rpcinfo -p 192.168.56.102`

**Screenshot:**

![screenshot](images/12_rpcinfo.png)

**Result (selected):**

| Program | Version | Protocol | Port | Service |
|---|---|---|---|---|
| 100000 | 2 | tcp/udp | 111 | portmapper |
| 100024 | 1 | tcp/udp | dynamic | status |
| 100003 | 2–4 | tcp/udp | 2049 | nfs |
| 100021 | 1, 3, 4 | tcp/udp | dynamic | nlockmgr |
| 100005 | 1, 2 | tcp/udp | dynamic | mountd |

**Interpretation:** The portmapper on port 111 reveals every RPC service on the host. An attacker can locate the NFS and mount services without authenticating.

**Risk and mitigation:** Block port 111 and the dynamic RPC ports with a firewall, and disable RPC services that aren't used.

## 4. Summary of Completed Challenges

| # | Challenge | Status |
|---|---|---|
| 1 | NetBIOS enumeration | Completed |
| 2 | Fast Nmap scan (plus `-sV`) | Completed |
| 5 | TTL OS fingerprinting | Completed |
| 7 | SMTP VRFY/EXPN | Completed |
| 9 | FTP banner | Completed |
| 10 | Anonymous FTP login | Completed |
| 11 | SMB NSE enumeration | Completed |
| 13 | NFS exports | Completed |
| 17 | OS detection | Completed |
| 19 | RPC info | Completed |

Ten challenges were completed, meeting the minimum requirement.

## 5. Conclusion

The enumeration showed that the target is a Linux host with many open services, most of them outdated and several misconfigured. The most serious findings were:

- The root filesystem is exported over NFS to all clients (Challenge 13).
- Anonymous FTP login is enabled on vsftpd 2.3.4, a version with a known backdoor (Challenges 9 and 10).
- Legacy and unencrypted services (Telnet, rsh/rlogin, VNC) are exposed.
- Version information for SMB, FTP, SMTP, and databases is freely available, which makes targeted attacks easier.

A defender should prioritize these fixes: restrict NFS exports, disable anonymous FTP, upgrade vsftpd and Samba, close legacy ports, and place a firewall in front of the RPC, SMB, and database services.
