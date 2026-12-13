# Lab C5: Enumeration - Technical Report

| | |
|---|---|
| **Name** | SITI NURZULYANA BINTI YUSREE |
| **Student ID** | 52215125509 |
| **Class** | L01-B04 |
| **Course** | IKB21403 Vulnerability Analysis |
| **Lab** | Chapter 5 - Enumeration |
| **Date of testing** | 13 December 2026 |

> **Scope and authorisation.** All active scanning was done against a Metasploitable 2 virtual machine that I run myself, on an isolated VirtualBox Host-only network. DNS challenges that needed a public target used `zonetransfer.me`, a domain published for practising zone transfers, and one set of DNS cache-snooping queries went to the public resolver `1.1.1.1`. Nothing was exploited. The NFS share was mounted read-only and unmounted afterwards.

## Table of Contents

1. [Environment](#1-environment)
2. [Results at a glance](#2-results-at-a-glance)
3. [Section A - Basic Enumeration (Challenges 1-10)](#3-section-a---basic-enumeration)
4. [Section B - Intermediate Enumeration (Challenges 11-20)](#4-section-b---intermediate-enumeration)
5. [Section C - Advanced Enumeration (Challenges 21-30)](#5-section-c---advanced-enumeration)
6. [Summary of findings](#6-summary-of-findings)
7. [Conclusion and recommendations](#7-conclusion-and-recommendations)
8. [Limitations](#8-limitations)
9. [References](#9-references)

---

## 1. Environment

| Role | Machine | Address |
|---|---|---|
| Attacker (Linux) | Kali Linux 2026.1 in VirtualBox, nmap 7.98 | `192.168.56.102` (eth1, Host-only), `10.0.2.15` (eth0, NAT) |
| Attacker (Windows) | Windows 11 host | `192.168.56.1` (Host-only adapter) |
| Victim | Metasploitable 2 (Ubuntu 8.04, Linux 2.6 kernel) | `192.168.56.101` |
| Public targets | `zonetransfer.me` (DNS practice domain), `1.1.1.1` (public resolver) | - |

**Network layout.** Metasploitable and Kali share a Host-only network (`192.168.56.0/24`), and the Windows host can reach the same network through its Host-only adapter. Kali also has a second NAT adapter so it can install tools and reach the internet. Metasploitable has no internet access.

**Tools used.** nmap, nbtscan, nmblookup, nbtstat, nslookup, dig, dnsrecon, snmpwalk, ldapsearch, ntpq, ntptrace, nc, ftp, enum4linux, smbclient, showmount, rpcinfo, finger, ike-scan, smtp-user-enum, Wireshark.

---

## 2. Results at a glance

| Section | Completed with results | Service not present (negative result) | Not completed |
|---|---|---|---|
| A (1-10) | 1, 2, 3, 5*, 7, 9, 10 | 4, 6, 8 | - |
| B (11-20) | 11, 12, 13, 15, 16, 17, 19 | 14, 18, 20 | - |
| C (21-30) | 22, 23, 24, 26, 29, 30 | 25, 28 | 21, 27 |

\* #5 compared Metasploitable's TTL only; the check against the Windows host could not be completed because Windows blocked the ping (see C5).

**Most serious findings**

1. **NFS exports the whole file system (`/`) to every host** (C13). A read-only mount listed every directory, including `/home`.
2. **vsFTPd 2.3.4**, a release known to contain a backdoor (CVE-2011-2523), announced itself in the FTP banner (C9, C16).
3. **Samba 3.0.20 with anonymous (null) sessions.** Users, shares and the password policy could be read without credentials, and the `tmp` share is anonymously writable (C11, C12).
4. **A root shell service listening on port 1524** (C16, C26).
5. **35 local usernames leaked** through SMB and SMTP VRFY, with **no account lockout** configured (C11, C12, C29).

---

## 3. Section A - Basic Enumeration

### Challenge 1 - NetBIOS Enumeration

**Objective.** Read the NetBIOS name table from the target.

**Commands.**
```
nbtstat -a 192.168.56.101        (Windows)
nmblookup -A 192.168.56.101      (Kali)
nbtscan 192.168.56.101           (Kali)
```

**Evidence.**

![nbtstat on Windows](images/Screenshot%202026-12-13%20182114.png)

*Figure 1.1 - `nbtstat` on Windows. Only the Host-only adapter (192.168.56.1) reaches the target; other adapters report "Host not found".*

![nmblookup on Kali](images/Screenshot%202026-12-13%20183122.png)

*Figure 1.2 - `nmblookup -A` on Kali returns the same name table.*

![nbtscan on Kali](images/Screenshot%202026-12-13%20183425.png)

*Figure 1.3 - `nbtscan` shows the host as a NetBIOS server named METASPLOITABLE.*

**Findings.**

| Name | Code | Type | Meaning |
|---|---|---|---|
| METASPLOITABLE | `<00>` | Unique | Workstation / hostname |
| METASPLOITABLE | `<03>` | Unique | Messenger service |
| METASPLOITABLE | `<20>` | Unique | File server service (SMB is running) |
| ..__MSBROWSE__. | `<01>` | Group | Master browser |
| WORKGROUP | `<00>` | Group | Workgroup name |
| WORKGROUP | `<1d>` | Unique | Master browser for the workgroup |
| WORKGROUP | `<1e>` | Group | Browser elections |

**Analysis.** With no credentials, the target gave away its hostname, its workgroup and the fact that it serves files over SMB. That points an attacker straight at ports 139 and 445 (C11, C12). The MAC address shows as all zeros because Samba does not report the real one over NetBIOS; the real address (08:00:27:D5:6A:89) appears in the nmap output in C2.

**Mitigation.** Disable NetBIOS over TCP/IP where it is not needed and block UDP 137-139 at the firewall.

---

### Challenge 2 - Fast Nmap Scan

**Objective.** Find open ports quickly.

**Command.** `nmap -F 192.168.56.101`

**Evidence.**

![nmap fast scan](images/Screenshot%202026-12-13%20183453.png)

*Figure 2.1 - `nmap -F` finds 18 open TCP ports.*

**Findings.** 18 open ports out of the 100 most common: 21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 and 445 (SMB), 513 (login), 514 (shell), 2049 (nfs), 2121 (ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11) and 8009 (ajp13). The other 82 were closed. The scan took 0.69 seconds.

**Analysis.** The host exposes a very large attack surface. Telnet, FTP and the r-services (513, 514) send credentials in clear text or rely on trust, and the databases and remote desktop ports are reachable straight from the network. `-F` only checks the top 100 ports, so it misses services such as 1524 and 6667; the full scan in C26 finds 30.

**Mitigation.** Turn off services that are not needed and firewall the rest.

---

### Challenge 3 - DNS Records

**Objective.** Collect public DNS records for a domain.

**Commands.** I used `zonetransfer.me`.
```
nslookup zonetransfer.me
nslookup -type=MX zonetransfer.me
nslookup -type=NS zonetransfer.me
dig zonetransfer.me A / AAAA +short / MX / NS / TXT +short / ANY
```

**Evidence.**

![nslookup A record](images/Screenshot%202026-12-13%20183618.png)

*Figure 3.1 - `nslookup`: A record 167.172.5.31.*

![nslookup MX](images/Screenshot%202026-12-13%20183643.png)

*Figure 3.2 - `nslookup -type=MX`: seven Google mail servers.*

![nslookup NS](images/Screenshot%202026-12-13%20183659.png)

*Figure 3.3 - `nslookup -type=NS`: nsztm1.digi.ninja and nsztm2.digi.ninja.*

![dig A and MX](images/Screenshot%202026-12-13%20183821.png)

*Figure 3.4 - `dig` for the A and MX records.*

![dig MX, NS, TXT, ANY](images/Screenshot%202026-12-13%20183829.png)

*Figure 3.5 - `dig` for NS, TXT and the start of ANY.*

![dig ANY](images/Screenshot%202026-12-13%20183853.png)

*Figure 3.6 - End of the `dig ANY` answer.*

**Findings.**

| Record | Value |
|---|---|
| A | 167.172.5.31 |
| AAAA | none returned |
| MX | `ASPMX.L.GOOGLE.COM` (priority 0), `ALT1` and `ALT2.ASPMX.L.GOOGLE.COM` (10), `ASPMX2` to `ASPMX5.GOOGLEMAIL.COM` (20) |
| NS | nsztm1.digi.ninja (81.4.108.41), nsztm2.digi.ninja (5.196.105.10) |
| TXT | `google-site-verification=...` |

**Analysis.** Public records alone show where the web server is, who handles mail (Google, so phishing mail that imitates Google would look believable), and which servers are authoritative, which is the target for the zone transfer in C15. The answers came from my local resolver (192.168.0.1), so they are non-authoritative.

**Mitigation.** Publish only the records that are needed and keep internal names out of public zones.

---

### Challenge 4 - SNMPwalk

**Objective.** Read system information through SNMP with the `public` community string.

**Commands.**
```
sudo nmap -sU -p161 192.168.56.101
snmpwalk -v1 -c public 192.168.56.101
```

**Evidence.**

![nmap UDP 161](images/Screenshot%202026-12-13%20184046.png)

*Figure 4.1 - 161/udp is closed.*

![snmpwalk timeout](images/Screenshot%202026-12-13%20184238.png)

*Figure 4.2 - `snmpwalk` gets no response.*

**Findings.** Port 161/udp is closed and `snmpwalk` returned "Timeout: No Response".

**Analysis.** Metasploitable 2 does not run SNMP, so nothing leaked. A server with SNMP v1 or v2c and the default `public` string would reveal its OS description, interfaces, uptime and sometimes running processes to anyone. Because UDP gives no "refused" reply, a closed port shows up as a timeout.

**Mitigation.** Disable SNMP if unused, otherwise use SNMPv3 with authentication and change default community strings.

---

### Challenge 5 - TTL OS Fingerprinting

**Objective.** Guess the operating system family from the TTL in ping replies.

**Commands.** `ping 192.168.56.101` (Windows) and `ping -c 3 192.168.56.1` (Kali).

**Evidence.**

![ping from Windows, TTL 64](images/Screenshot%202026-12-13%20184417.png)

*Figure 5.1 - Replies from Metasploitable with TTL=64.*

![ping from Kali to the Windows host](images/Screenshot%202026-12-13%20184503.png)

*Figure 5.2 - The ping from Kali to the Windows host gets no replies (100% loss).*

**Findings.** Metasploitable answers with **TTL = 64**, which matches Linux/Unix. The planned comparison with the Windows host (expected TTL 128) failed because the Windows firewall drops incoming ICMP echo requests, so there were no replies to read.

**Analysis.** Different operating systems use different starting TTLs (64 Linux/Unix, 128 Windows, 255 Cisco/BSD). Both machines are directly connected, so the received value equals the starting value. The result agrees with nmap (C17) and Wireshark (C24).

**Limitation.** TTL falls by one per router hop, can be changed by an administrator, and ICMP can be filtered, as happened here. It only identifies the OS family.

---

### Challenge 6 - Anonymous LDAP Query

**Objective.** Test whether an LDAP server allows an anonymous bind.

**Commands.**
```
nmap -p389 192.168.56.101
ldapsearch -x -H ldap://192.168.56.101 -b "dc=example,dc=com"
```

**Evidence.**

![LDAP closed](images/Screenshot%202026-12-13%20184601.png)

*Figure 6.1 - 389/tcp is closed and `ldapsearch` reports "Can't contact LDAP server (-1)".*

**Findings.** Port 389 is closed and `ldapsearch` could not connect.

**Analysis.** No LDAP service runs on this target, so the anonymous-bind policy could not be tested. Where anonymous binds are allowed, anyone can list users, descriptions and group membership and use them for password spraying.

**Mitigation.** Require authenticated binds and limit what anonymous users can read.

---

### Challenge 7 - SMTP VRFY / EXPN

**Objective.** Check whether the mail server confirms which users exist.

**Commands.** `nc -nv 192.168.56.101 25`, then `HELO test`, `VRFY root`, `VRFY msfadmin`, `VRFY fakeuser123`, `EXPN admin`, `QUIT`.

**Evidence.**

![SMTP session](images/Screenshot%202026-12-13%20184818.png)

*Figure 7.1 - Manual SMTP session.*

**Findings.**

| Command | Reply | Meaning |
|---|---|---|
| (banner) | `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` | Hostname, software and OS disclosed |
| `VRFY root` | `252 2.0.0 root` | Account exists |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` | Account exists |
| `VRFY fakeuser123` | `550 5.1.1 ... User unknown in local recipient table` | Does not exist |
| `EXPN admin` | `502 5.5.2 Error: command not recognized` | EXPN is disabled |

**Analysis.** Valid and invalid names get different replies, so anyone can confirm account names and build a target list for password attacks. EXPN is disabled, so mailing lists cannot be expanded. Challenge 29 repeats this at scale.

**Mitigation.** Set `disable_vrfy_command = yes` in Postfix and hide the version banner.

---

### Challenge 8 - NTP Enumeration

**Objective.** List the time peers of an NTP server.

**Commands.** `sudo nmap -sU -p123 192.168.56.101` and `ntpq -p 192.168.56.101`.

**Evidence.**

![NTP port closed](images/Screenshot%202026-12-13%20184844.png)

*Figure 8.1 - 123/udp is closed.*

**Findings.** Port 123/udp is closed, so there is no NTP service to query. (`ntpq` was not installed on Kali at first and had to be installed from the `ntpsec` package; the query itself was not repeated afterwards.)

**Analysis.** A reachable NTP server can disclose its upstream peers, stratum and internal addresses. Older servers that answer the `monlist` command can also be abused for traffic amplification.

**Mitigation.** Do not expose NTP query interfaces to untrusted networks; restrict with `noquery`.

---

### Challenge 9 - FTP Banner

**Objective.** Read the FTP server banner.

**Command.** `nc -nv 192.168.56.101 21`

**Evidence.**

![FTP banner](images/Screenshot%202026-12-13%20185115.png)

*Figure 9.1 - Banner `220 (vsFTPd 2.3.4)`.*

**Findings.** Version: **vsFTPd 2.3.4**.

**Analysis.** This exact release was distributed with a backdoor in 2011 (CVE-2011-2523). One connection with no login was enough to learn the version and therefore the exposure. I did not try to use the backdoor, since this lab covers enumeration only.

**Mitigation.** Upgrade the FTP server and suppress version banners.

---

### Challenge 10 - Anonymous FTP Login

**Objective.** Check whether FTP accepts anonymous logins.

**Commands.** `ftp 192.168.56.101`, user `anonymous`, empty password, then `pwd`, `ls -la`, `bye`.

**Evidence.**

![anonymous FTP](images/Screenshot%202026-12-13%20185154.png)

*Figure 10.1 - Anonymous login succeeds (`230 Login successful`).*

**Findings.** Login as `anonymous` worked. The root directory `/` is empty and owned by root (`drwxr-xr-x`), so it is readable but not writable by an anonymous user. The server reported a UNIX system type.

**Analysis.** Anyone on the network can log in without credentials. The empty, read-only directory limits the immediate impact, but any file placed there would be public, and FTP sends data in clear text. Together with the backdoored version in C9, this service is high risk. Write access was judged from the permissions shown, not by uploading a file.

**Mitigation.** Disable anonymous access and use SFTP.

---

## 4. Section B - Intermediate Enumeration

### Challenge 11 - SMB NSE Enumeration

**Objective.** Identify the OS, users and shares using nmap scripts.

**Commands.**
```
nmap --script smb-os-discovery -p445 192.168.56.101
nmap --script smb-enum-users -p445 192.168.56.101
nmap --script smb-enum-shares -p445 192.168.56.101
```

**Evidence.**

![smb-os-discovery](images/Screenshot%202026-12-13%20185308.png)

*Figure 11.1 - `smb-os-discovery`.*

![smb-enum-users first half](images/Screenshot%202026-12-13%20185317.png)

*Figure 11.2 - `smb-enum-users`, first half.*

![smb-enum-users second half](images/Screenshot%202026-12-13%20185332.png)

*Figure 11.3 - `smb-enum-users`, second half.*

![smb-enum-shares](images/Screenshot%202026-12-13%20185342.png)

*Figure 11.4 - `smb-enum-shares`.*

**Findings.**
- **OS:** Unix, **Samba 3.0.20-Debian**. Computer name `metasploitable`, domain `localdomain`, FQDN `metasploitable.localdomain`.
- **Users:** about 35 accounts listed through an anonymous session. Two ordinary accounts are enabled, `msfadmin` (RID 3000) and `user` (RID 3002). The rest, such as `root`, `ftp`, `mysql` and `postgres`, are flagged as disabled.
- **Shares** (account used: blank):

| Share | Type | Anonymous access |
|---|---|---|
| ADMIN$ | IPC | none |
| IPC$ | IPC | READ/WRITE |
| opt | Disk | none |
| print$ | Disk | none |
| tmp ("oh noes!") | Disk | **READ/WRITE** |

**Analysis.** Without logging in, I got a complete user list and found a writable share. That is a ready-made starting point for password guessing or file upload. Samba 3.0.20 is also affected by CVE-2007-2447 (the `usermap_script` command injection); that was noted from the version only and not tested. Write access was reported by nmap and not tried by uploading a file.

**Mitigation.** Disable null sessions (`restrict anonymous = 2`), remove anonymous write from `tmp`, and upgrade Samba.

---

### Challenge 12 - Enum4linux

**Objective.** Collect users, groups, shares and password policy in one run.

**Command.** `enum4linux -a 192.168.56.101 | tee ~/enum4linux.txt`

**Evidence.**

![enum4linux target information](images/Screenshot%202026-12-13%20185521.png)

*Figure 12.1 - Target information, workgroup, NetBIOS names and the session check (null session allowed).*

![enum4linux OS info and users](images/Screenshot%202026-12-13%20185530.png)

*Figure 12.2 - OS information from `srvinfo` and the user list.*

![enum4linux share enumeration](images/Screenshot%202026-12-13%20185537.png)

*Figure 12.3 - Share list and share mapping.*

![enum4linux password policy](images/Screenshot%202026-12-13%20185545.png)

*Figure 12.4 - Password policy.*

![enum4linux RID cycling](images/Screenshot%202026-12-13%20185551.png)

*Figure 12.5 - Group enumeration and RID cycling.*

![enum4linux finished](images/Screenshot%202026-12-13%20185556.png)

*Figure 12.6 - End of the run.*

**Findings.**

| Item | Result |
|---|---|
| Session | Null session accepted (username `''`, password `''`) |
| Workgroup / master | WORKGROUP / METASPLOITABLE |
| OS (srvinfo) | Samba 3.0.20-Debian |
| Users | 35 accounts. `msfadmin` and `user` have flag `0x10` (enabled); the others `0x11` (disabled) |
| Shares | print$, tmp, opt, IPC$, ADMIN$. Only `tmp` could be mapped and listed |
| Password policy | Minimum length 5, no history, no maximum age, complexity flags `000000`, **lockout threshold: None** |
| Groups | Normal group enumeration returned nothing. RID cycling found the domain SID `S-1-5-21-1042354039-2475377354-766472396`, Administrator (500), Domain Admins (512), Domain Users (513), Domain Guests (514) and Unix groups (adm, tty, disk, kmem, dialout, fax, voice, cdrom and others) |

**Analysis.** One unauthenticated scan produced a username list, the two active accounts, and a policy with no complexity and no lockout, which allows unlimited password guessing. The results match C11. RID cycling shows that hiding group enumeration is not enough, because the identifiers can still be walked.

**Limitation.** The two policy methods disagreed on minimum length (5 versus 0), and some steps printed errors (for example "Can't get OS info with smbclient"), but the same data was obtained another way.

**Mitigation.** Block null sessions, enforce a lockout threshold, and require strong passwords.

---

### Challenge 13 - NFS Exports

**Objective.** List what the NFS server shares.

**Commands.**
```
showmount -e 192.168.56.101
sudo mount -t nfs -o ro,nolock 192.168.56.101:/ /mnt/nfs
ls /mnt/nfs ; ls /mnt/nfs/home
sudo umount /mnt/nfs
```

**Evidence.**

![NFS export list and read-only mount](images/Screenshot%202026-12-13%20185703.png)

*Figure 13.1 - `showmount -e` shows `/ *`; the read-only mount lists the root file system and `/home`.*

**Findings.** The server exports **the whole file system (`/`) to every host (`*`)**. The read-only mount showed the standard top-level directories (bin, boot, etc, home, root, usr, var and others), and `/home` contains `ftp`, `msfadmin`, `service` and `user`. The share was unmounted afterwards.

**Analysis.** This is a critical misconfiguration. Any machine on the network can read the server's configuration and every user's files. The home directory names match the accounts found through SMB (C11, C12), which confirms them a third time. The mount was read-only on purpose, so nothing on the target was changed and write access was not tested.

**Mitigation.** Never export `/`. Restrict exports to named hosts with `ro,root_squash` and firewall ports 111 and 2049.

---

### Challenge 14 - SNMP NSE

**Objective.** Pull the system description and process list using nmap SNMP scripts.

**Command.** `sudo nmap -sU -p161 --script=snmp-sysdescr,snmp-processes 192.168.56.101`

**Evidence.**

![SNMP NSE](images/Screenshot%202026-12-13%20185721.png)

*Figure 14.1 - 161/udp is closed and the scripts produce no output.*

**Findings.** Port 161/udp is closed; neither script returned anything.

**Analysis.** NSE scripts only run against open ports. This confirms C4: SNMP is not running, so no OS description or process list leaked.

---

### Challenge 15 - DNS Zone Transfer

**Objective.** Test whether a name server hands out its full zone.

**Commands.**
```
dig axfr zonetransfer.me @nsztm1.digi.ninja
dnsrecon -d zonetransfer.me -t axfr
```

**Evidence.**

![dig AXFR first part](images/Screenshot%202026-12-13%20190047.png)

*Figure 15.1 - `dig axfr`, first part of the zone.*

![dig AXFR end and dnsrecon start](images/Screenshot%202026-12-13%20190055.png)

*Figure 15.2 - End of the zone (`XFR size: 53 records`) and the start of `dnsrecon`.*

![dnsrecon records 1](images/Screenshot%202026-12-13%20190108.png)

*Figure 15.3 - `dnsrecon` output, part 1.*

![dnsrecon records 2](images/Screenshot%202026-12-13%20190117.png)

*Figure 15.4 - `dnsrecon` output, part 2 (second server).*

![dnsrecon records 3](images/Screenshot%202026-12-13%20190127.png)

*Figure 15.5 - `dnsrecon` output, part 3.*

![dnsrecon finished](images/Screenshot%202026-12-13%20190133.png)

*Figure 15.6 - `dnsrecon` finished.*

**Findings.** `dig axfr` returned the **complete zone, 53 records**. `dnsrecon` reported "Zone Transfer was successful" on **both** name servers (81.4.108.41 and 5.196.105.10). Notable records:

| Category | Records |
|---|---|
| Internal DNS | `internal` NS to `intns1` (81.4.108.41) and `intns2` (5.196.105.10) |
| Offices | `dc-office` 143.228.181.132, `canberra-office` 202.14.81.230, `office` 4.23.39.254 |
| Remote access | `vpn` 174.36.59.154, `owa` 207.46.197.32 |
| Staging and test | `staging` (CNAME to www.sydneyoperahouse.com), `testing` (CNAME to www.zonetransfer.me) |
| System information | `HINFO "Casio fx-700G" "Windows XP"` |
| People | `contact` TXT naming a person with a phone number and email, `RP` record |
| Location | `LOC` record with coordinates |
| Test payloads | TXT records containing a SQL injection string, an XSS string and a Shellshock string |
| DNSSEC | DNSKEY with algorithm `RSASHA1-NSEC3-SHA1` |

**Analysis.** One query mapped the entire zone, including hosts that normal lookups (C3) never showed: VPN, webmail, office addresses and staging. It also exposes naming conventions and personal contact details useful for phishing. The payload records show that data pulled from DNS must be treated as untrusted by any tool that displays it.

**Limitation.** `zonetransfer.me` is misconfigured on purpose for training; real servers normally refuse AXFR. Some records are intentionally fake.

**Mitigation.** Allow zone transfers only to named secondary servers (`allow-transfer`) and use TSIG.

---

### Challenge 16 - Version Detection

**Objective.** Identify service names and versions.

**Command.** `nmap -sV 192.168.56.101`

**Evidence.**

![nmap -sV](images/Screenshot%202026-12-13%20190223.png)

*Figure 16.1 - `nmap -sV`: 23 open services with versions (scan time 13.03 s).*

**Findings.**

| Port | Service | Version |
|---|---|---|
| 21 | ftp | vsftpd 2.3.4 |
| 22 | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 111 | rpcbind | 2 (RPC #100000) |
| 139, 445 | netbios-ssn | Samba smbd 3.X - 4.X |
| 512, 513, 514 | exec, login, shell | netkit-rsh rexecd, rlogind, rshd |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| **1524** | **bindshell** | **Metasploitable root shell** |
| 2049 | nfs | 2-4 (RPC #100003) |
| 2121 | ftp | ProFTPD 1.3.1 |
| 3306 | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432 | postgresql | PostgreSQL 8.3.0 - 8.3.7 |
| 5900 | vnc | VNC (protocol 3.3) |
| 6000 | X11 | access denied |
| 6667 | irc | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv 1.3 |
| 8180 | http | Apache Tomcat/Coyote JSP engine 1.1 |

The scan also leaked the host names `metasploitable.localdomain` and `irc.Metasploitable.LAN`.

**Analysis.** Almost everything is years out of date. The most serious are the root shell on port 1524, vsftpd 2.3.4 (CVE-2011-2523), Samba 3.0.20 (CVE-2007-2447) and UnrealIRCd (some 3.2.8.1 downloads were backdoored, CVE-2010-2075). With exact versions, an attacker can look up public exploits directly. Port 2121 was shown as "ccproxy-ftp" in C2 but is really ProFTPD, and 512, 1099, 1524, 6667 and 8180 were missed by the fast scan.

**Limitation.** A version number alone does not prove a vulnerability, since fixes can be back-ported, and some results are ranges (Samba "3.X - 4.X").

**Mitigation.** Patch or remove each service and stop advertising versions.

---

### Challenge 17 - OS Detection

**Objective.** Fingerprint the operating system with nmap.

**Commands.** `sudo nmap -O 192.168.56.101` and `sudo nmap -O --osscan-guess 192.168.56.101`

**Evidence.**

![nmap -O](images/Screenshot%202026-12-13%20190257.png)

*Figure 17.1 - `nmap -O` and the start of `--osscan-guess`.*

![nmap -O --osscan-guess](images/Screenshot%202026-12-13%20190305.png)

*Figure 17.2 - End of the `--osscan-guess` run.*

**Findings.** Device type: general purpose. Running: **Linux 2.6.X**. OS details: **Linux 2.6.9 - 2.6.33** (CPE `cpe:/o:linux:linux_kernel:2.6`). Network distance: 1 hop. nmap printed no accuracy percentage in either run, because it found a match rather than a list of guesses.

**Analysis.** The result agrees with the TTL (C5) and the packet fingerprint (C24). A 2.6-era kernel has many public local privilege-escalation bugs. In this scan nmap guessed some service names from port numbers (1524 as "ingreslock", 8180 as "unknown"), which `-sV` in C16 corrected.

**Limitation.** nmap gives a version range, not the exact kernel. `-O` needs root and sends unusual packets that an intrusion detection system could notice.

---

### Challenge 18 - Finger Enumeration

**Objective.** See whether the finger service lists users.

**Commands.** `nmap -p79 192.168.56.101` and `finger @192.168.56.101`

**Evidence.**

![finger refused](images/Screenshot%202026-12-13%20190333.png)

*Figure 18.1 - 79/tcp is closed and `finger` is refused.*

**Findings.** Port 79 is closed and `finger` reports "Connection refused".

**Analysis.** The service is disabled, so nothing leaked. If it were running, it would reveal logged-in users, home directories and last-login times.

**Mitigation.** Keep finger disabled.

---

### Challenge 19 - RPC Info

**Objective.** List registered RPC services.

**Command.** `rpcinfo -p 192.168.56.101`

**Evidence.**

![rpcinfo](images/Screenshot%202026-12-13%20190345.png)

*Figure 19.1 - `rpcinfo -p` output.*

**Findings.**

| Program | Service | Versions | Ports |
|---|---|---|---|
| 100000 | portmapper | 2 | 111 (tcp/udp) |
| 100003 | nfs | 2, 3, 4 | 2049 (tcp/udp) |
| 100005 | mountd | 1, 2, 3 | 42851 (udp), 45115 (tcp) |
| 100021 | nlockmgr | 1, 3, 4 | 49707 (udp), 48704 (tcp) |
| 100024 | status | 1 | 54012 (udp), 50969 (tcp) |

**Analysis.** The portmapper tells an attacker which RPC services are present and on which high ports, including ones a quick scan misses. It confirms the NFS setup behind C13, and the TCP ports it lists (45115, 48704, 50969) match the full scan in C26.

**Limitation.** Only RPC services are listed, and the dynamic ports change after a reboot.

**Mitigation.** Firewall port 111 and the RPC ports from untrusted networks.

---

### Challenge 20 - DNSSEC NSEC Enumeration

**Objective.** Try to walk a DNSSEC-signed zone through its NSEC records.

**Command.** `sudo nmap -sSU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=zonetransfer.me nsztm1.digi.ninja`

**Evidence.**

![dns-nsec-enum](images/Screenshot%202026-12-13%20190404.png)

*Figure 20.1 - "No NSEC records found".*

**Findings.** Ports 53/tcp and 53/udp are open, and the script found no NSEC records.

**Analysis.** The DNSKEY seen in C15 uses `RSASHA1-NSEC3-SHA1`, so the zone is signed with NSEC3, which hashes names and cannot be walked this way. The same zone was still fully exposed through AXFR in C15, so DNSSEC does not protect against a permissive zone transfer.

**Limitation.** Only one domain was tested, and NSEC3 hash cracking was not attempted.

---

## 5. Section C - Advanced Enumeration

### Challenge 21 - Windapsearch LDAP

**Result: not performed.** windapsearch queries an Active Directory domain controller with valid domain credentials. The target runs no LDAP service (C6) and there is no domain controller in this lab. Group information was obtained through SMB RID cycling instead (C12), which listed Domain Admins (512), Domain Users (513) and Domain Guests (514).

---

### Challenge 22 - Correlation Table

**Objective.** Merge usernames found by different sources.

**Sources used.** SMB NSE (C11), enum4linux (C12), SMTP VRFY (C7, C29) and the NFS `/home` listing (C13). LDAP and SNMP could not be used because those services are not running.

**Evidence.**

![NFS home directories](images/Screenshot%202026-12-13%20191954.png)

*Figure 22.1 - Home directories visible through the read-only NFS mount.*

**Correlation table.**

| Username | SMB NSE (C11) | enum4linux (C12) | SMTP VRFY (C7/C29) | NFS home (C13) | Notes |
|---|---|---|---|---|---|
| msfadmin | enabled | `0x10` (enabled) | 252, exists | `/home/msfadmin` | Active on all four sources |
| user | enabled | `0x10` (enabled) | 252, exists | `/home/user` | Active on all four sources |
| service | disabled | `0x11` (disabled) | 252, exists | `/home/service` | Disabled in Samba but has a home directory |
| ftp | disabled | `0x11` (disabled) | 252, exists | `/home/ftp` | Ties to the FTP service (C10) |
| root | disabled | `0x11`, RID 1000 | 252, exists | not under `/home` | Most privileged account |
| postgres | listed | listed ("PostgreSQL administrator") | 252, exists | - | Matches port 5432 |
| mysql | listed | listed ("MySQL Server") | 252, exists | - | Matches port 3306 |
| Administrator | - | RID 500 (RID cycling) | - | - | Well-known account name |

| Group | Source | Note |
|---|---|---|
| Domain Admins (512) | RID cycling (C12) | Privileged group exists |
| Domain Users (513), Domain Guests (514) | RID cycling (C12) | Default groups |
| adm, tty, disk, lp, mail, news, uucp, man, proxy, kmem, dialout, fax, voice, cdrom | RID cycling (C12) | Unix groups mapped into Samba |

**Analysis.** Different tools using different protocols all agree on the same accounts, which makes the findings reliable. `msfadmin` and `user` appear as enabled everywhere, and with no lockout policy (C12) they are the best brute-force targets. Cross-checking also exposed a tool error: nmap's SMTP script missed accounts that the manual test proved real (C29).

**Limitation.** Matching was by username only and no login was attempted.

---

### Challenge 23 - DNS Cache Snooping

**Objective.** Use non-recursive queries to see whether a name server has recently resolved a name.

**Commands.**
```
dig google.com @192.168.56.101 +norecurse
dig randomxyz12345abc.com @192.168.56.101 +norecurse
dig google.com @1.1.1.1 +norecurse
dig randomxyz12345abc.com @1.1.1.1 +norecurse
dig randomxyz12345abc.com @1.1.1.1                (normal query)
dig randomxyz12345abc.com @1.1.1.1 +norecurse
```

**Evidence.**

![MS2 google.com query](images/Screenshot%202026-12-13%20192017.png)

*Figure 23.1 - Metasploitable BIND, `google.com +norecurse`: no answer, referral to the root servers.*

![MS2 google.com query end](images/Screenshot%202026-12-13%20192027.png)

*Figure 23.2 - End of that reply (4 ms).*

![MS2 random domain](images/Screenshot%202026-12-13%20192036.png)

*Figure 23.3 - Metasploitable BIND, random domain `+norecurse`: also no answer.*

![1.1.1.1 google.com](images/Screenshot%202026-12-13%20192044.png)

*Figure 23.4 - Query to 1.1.1.1 (start of the `google.com` reply).*

![1.1.1.1 answer section](images/Screenshot%202026-12-13%20192056.png)

*Figure 23.5 - `google.com` is returned with six A records (TTL 291); the random domain gets SERVFAIL.*

![1.1.1.1 tail](images/Screenshot%202026-12-13%20192102.png)

*Figure 23.6 - End of the output.*

![random +norecurse](images/Screenshot%202026-12-13%20192125.png)

*Figure 23.7 - Random domain, `+norecurse`, SERVFAIL.*

![random normal query](images/Screenshot%202026-12-13%20192145.png)

*Figure 23.8 - Random domain, normal query: NXDOMAIN.*

![random +norecurse again](images/Screenshot%202026-12-13%20192203.png)

*Figure 23.9 - Random domain, `+norecurse` again: still SERVFAIL.*

**Findings.**

| Server | Query | Status | Answer | Result |
|---|---|---|---|---|
| 192.168.56.101 | google.com, no recursion | NOERROR | 0 answers, 13 root NS records | Not cached |
| 192.168.56.101 | random domain, no recursion | NOERROR | 0 answers, 13 root NS records | Not cached |
| 1.1.1.1 | google.com, no recursion | NOERROR | 6 A records, TTL 291 | **Cached** |
| 1.1.1.1 | random domain, no recursion | SERVFAIL | none ("no local cache to fulfill non recursion request") | Not cached |
| 1.1.1.1 | random domain, normal query | NXDOMAIN | none | Resolved from the internet |
| 1.1.1.1 | random domain, no recursion (again) | SERVFAIL | none | Still reported as not cached |

Metasploitable's replies carried the `ra` (recursion available) flag.

**Analysis (the snooping logic).** `+norecurse` clears the "recursion desired" bit, which asks the server to answer only from what it already has. An answer means someone using that resolver asked for the name recently; no answer means they did not. The remaining TTL shows roughly when: `google.com` had TTL 291 out of a usual 300, so it had been looked up only seconds earlier. Testing many names lets an attacker learn which sites and software an organisation uses without touching any victim. Metasploitable's BIND also offers recursion to anyone (`ra`), which makes it snoopable and usable for DNS amplification attacks.

**Limitation.** Metasploitable has no internet access, so its cache was empty and could only show "not cached". On 1.1.1.1 the random domain still returned SERVFAIL after a normal lookup, so that resolver does not hand out cached negative answers to non-recursive queries (or the second query reached a different cache). Snooping is therefore most reliable against resolvers that honour the RD flag and cache positive answers.

**Mitigation.** Restrict recursion to internal clients (`allow-recursion`) and block external non-recursive queries.

---

### Challenge 24 - Wireshark OS Detection

**Objective.** Fingerprint the OS passively from a TCP SYN/ACK packet.

**Method.** Captured on `eth1`, then triggered a connection with `nc -vz 192.168.56.101 22`. Display filter: `ip.src == 192.168.56.101 && tcp.flags.syn == 1 && tcp.flags.ack == 1`.

**Evidence.**

![nc trigger](images/Screenshot%202026-12-13%20192420.png)

*Figure 24.1 - `nc -vz` shows port 22 open, which produces the SYN/ACK.*

![Wireshark filtered packet](images/Screenshot%202026-12-13%20192703.png)

*Figure 24.2 - Packet 5, `22 -> 48130 [SYN, ACK]`, with the packet bytes below.*

![Wireshark packet window](images/Screenshot%202026-12-13%20192724.png)

*Figure 24.3 - The same packet opened in its own window. The status line shows `MSS=1460 SACK_PERM TSval=... WS=128`.*

**Findings** (read from the packet bytes in Figures 24.2 and 24.3).

| Field | Value |
|---|---|
| Packet | SYN/ACK from 192.168.56.101 port 22 to Kali port 48130, 74 bytes |
| IP TTL | `0x40` = **64** |
| IP flags | Don't Fragment set |
| TCP window size | `0x16a0` = **5792** |
| TCP header length | 40 bytes (20 bytes of options) |
| Options | MSS 1460, SACK permitted, timestamps, window scale 7 (WS=128) |

**Analysis.** This is passive OS fingerprinting: the target's TCP/IP stack behaves in a recognisable way. TTL 64 points to Linux, and a window of 5792 (4 times 1448, which is MSS 1460 minus the 12-byte timestamp option) with this option order is typical of a Linux 2.6 kernel. It agrees with C5 and C17. Anyone who can capture traffic can identify hosts without sending a single probe.

**Limitation.** The labelled TTL and window fields are not shown expanded in the screenshots, so I read them from the packet bytes. Window size and options can be changed by tuning or by network devices, so this is an indicator and not proof. A connection was triggered to generate the packet; true passive fingerprinting waits for natural traffic.

---

### Challenge 25 - IKE Scan VPN Fingerprinting

**Objective.** Identify a VPN gateway's authentication and algorithms.

**Commands.** `sudo nmap -sU -p500 192.168.56.101` and `sudo ike-scan 192.168.56.101`

**Evidence.**

![ike-scan](images/Screenshot%202026-12-13%20192834.png)

*Figure 25.1 - 500/udp is closed and `ike-scan` finds no handshake.*

**Findings.** Port 500/udp (isakmp) is closed. ike-scan 1.9.6: **0 returned handshake, 0 returned notify**.

**Analysis.** There is no IPsec VPN on this target to fingerprint. Against a real gateway, `ike-scan` reveals the authentication type, encryption and hash algorithms, and Aggressive Mode with a pre-shared key can let an attacker capture a hash to crack offline.

**Limitation.** NAT-T (UDP 4500) was not tested.

---

### Challenge 26 - Full Enumeration Profile

**Objective.** Combine everything into one profile of the target.

**Command.** `sudo nmap -p- -sV -O 192.168.56.101 -oN ~/full_profile.txt`

**Evidence.**

![Full scan part 1](images/Screenshot%202026-12-13%20193142.png)

*Figure 26.1 - Full scan, first part.*

![Full scan part 2](images/Screenshot%202026-12-13%20193151.png)

*Figure 26.2 - Full scan, second part and OS result (154.72 seconds).*

**Findings.** **30 open TCP ports** (65,505 closed). Compared with C16, the full scan adds 3632 (distccd v1, GNU 4.2.4), 6697 (UnrealIRCd), 8787 (Ruby DRb RMI), 45045 (java-rmi), 45115 (mountd), 48704 (nlockmgr) and 50969 (status). The last three match the RPC ports from C19. OS: Linux 2.6.9 - 2.6.33.

**Target profile.**

| # | Area | Summary | Source |
|---|---|---|---|
| 1 | Open ports | 30 TCP ports, including telnet, r-services, databases, VNC/X11 and a root shell on 1524 | C2, C16, C26 |
| 2 | OS fingerprint | Linux 2.6.x. TTL 64, window 5792 | C5, C17, C24 |
| 3 | Service versions | vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, BIND 9.4.2, Samba 3.0.20, ProFTPD 1.3.1, MySQL 5.0.51a, PostgreSQL 8.3, UnrealIRCd, distccd 4.2.4, Tomcat/Coyote 1.1 | C9, C16, C26 |
| 4 | SMB users and shares | 35 users (active: msfadmin, user); `tmp` anonymously writable; no lockout, no complexity | C1, C11, C12 |
| 5 | DNS architecture | Metasploitable's BIND 9.4.2 offers open recursion. On the public test domain: records via A/MX/NS/TXT, 53 records leaked by AXFR, NSEC3 prevents zone walking | C3, C15, C20, C23 |
| 6 | LDAP users and groups | LDAP not running; domain groups found through SMB RID cycling instead | C6, C12 |
| 7 | NFS exports | `/` exported to everyone | C13, C19 |
| 8 | SNMP info | Not running (161/udp closed) | C4, C14 |
| 9 | NTP topology | Not running (123/udp closed) | C8, C28 |
| 10 | RPC services | portmapper, nfs, mountd, nlockmgr, status | C19, C26 |

**Analysis (top risks).** (1) Root shell on 1524, (2) vsftpd 2.3.4 backdoor, (3) Samba 3.0.20, (4) NFS exporting `/` to everyone, (5) distccd and Ruby DRb exposed, (6) username leakage with no lockout, (7) clear-text services and open DNS recursion.

**Limitation.** UDP was only checked on specific ports (53, 123, 161, 500), not scanned in full. LDAP, SNMP, NTP and IKE could not be profiled because they are not running.

---

### Challenge 27 - IPv6 Discovery

**Result: not performed.** The IPv6 test (`ping -6` and `nmap -6 -O` against the target's link-local address) was not completed, so there is no evidence to report. This category is marked as untested in C30.

---

### Challenge 28 - NTP Trace

**Objective.** Trace a chain of NTP servers back to their time source.

**Command.** `ntptrace 192.168.56.101`

**Evidence.**

![ntptrace](images/Screenshot%202026-12-13%20193507.png)

*Figure 28.1 - `ntptrace` returns without printing any server chain.*

**Findings.** No chain was printed.

**Analysis.** This is consistent with C8: no NTP service answers on this target, so there is nothing to trace back to a stratum 1 source. A working chain would look like `server (stratum 3) -> server (stratum 2) -> GPS source (stratum 1)`.

**Limitation.** The command printed nothing at all, so I treat this as an attempt with no data rather than as a confirmed negative.

---

### Challenge 29 - SMTP Enumeration via Nmap

**Objective.** Enumerate mail users and test for open relay with nmap, and compare against other tools.

**Commands.**
```
nmap -p25 --script=smtp-enum-users 192.168.56.101
nmap -p25 --script=smtp-open-relay 192.168.56.101
nmap -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={VRFY} 192.168.56.101
grep -oP 'user:\[\K[^\]]+' ~/enum4linux.txt > ~/users.txt
(echo "HELO test"; for u in $(cat ~/users.txt) fakeuser123; do echo "VRFY $u"; sleep 0.2; done; echo "QUIT") | nc 192.168.56.101 25
smtp-user-enum -M VRFY -U ~/users.txt -t 192.168.56.101
```

**Evidence.**

![nmap SMTP scripts](images/Screenshot%202026-12-13%20193625.png)

*Figure 29.1 - The commands, with `smtp-enum-users` failing on RCPT and `smtp-open-relay` reporting no relay.*

![VRFY method and loop start](images/Screenshot%202026-12-13%20193638.png)

*Figure 29.2 - `smtp-enum-users` with VRFY ("Couldn't find any accounts") and the start of the VRFY loop.*

![VRFY loop](images/Screenshot%202026-12-13%20193651.png)

*Figure 29.3 - VRFY loop: `252` for the users and `550` for `fakeuser123`.*

![smtp-user-enum start](images/Screenshot%202026-12-13%20193700.png)

*Figure 29.4 - `smtp-user-enum` settings and first results.*

![smtp-user-enum results](images/Screenshot%202026-12-13%20193708.png)

*Figure 29.5 - `smtp-user-enum`: 35 results.*

**Findings.**

| Test | Result |
|---|---|
| `smtp-enum-users` (default) | "Method RCPT returned a unhandled status code" |
| `smtp-enum-users` (VRFY) | "Couldn't find any accounts" |
| Manual VRFY loop (35 users plus a fake one) | `252` for every real user, `550` for `fakeuser123` |
| `smtp-user-enum -M VRFY` | **35 results**, all "exists", in about one second |
| `smtp-open-relay` | "Server doesn't seem to be an open relay, all tests failed" |

**Analysis.** The server confirms every local account, and the 35 names match the SMB results exactly (C11, C12). nmap's script gave a **false negative** because it treats only `250` as success, while Postfix answers `252` for valid users. The weakness was real, which shows why a finding should be confirmed with a second tool. The server is **not an open relay**, so it cannot be used to send spam.

**Limitation.** The user list came from SMB, so mail-only aliases would not be found. The relay test ran from the local network only.

**Mitigation.** `disable_vrfy_command = yes` in Postfix.

---

### Challenge 30 - Final CTF Enumeration

**Objective.** Identify as many of the expected weaknesses as possible on the target.

**Command (extra evidence).** `smbclient -L //192.168.56.101 -N`

**Evidence.**

![smbclient anonymous](images/Screenshot%202026-12-13%20193749.png)

*Figure 30.1 - Anonymous (guest) login to SMB succeeds and lists the shares.*

**Checklist.**

| # | Category | Found | Evidence |
|---|---|---|---|
| 1 | OS: Linux | Yes (Linux 2.6) | C5, C17, C24 |
| 2 | Dozens of open ports | Yes (30 TCP) | C26 |
| 3 | SMB guest login | Yes (null session, `tmp` writable) | C11, C12, C30 |
| 4 | SNMP `public` string | No (161/udp closed) | C4, C14 |
| 5 | DNS zone transfer | Yes, on the public practice domain (53 records) | C15 |
| 6 | LDAP anonymous bind | No (389/tcp closed) | C6 |
| 7 | NFS export | Yes (`/` to `*`) | C13 |
| 8 | SMTP VRFY shows valid users | Yes (35 users) | C7, C29 |
| 9 | IKE scan shows PSK | No (500/udp closed) | C25 |
| 10 | IPv6 address responding | Not tested | C27 |
| 11 | NTP pointing to upstream servers | No (123/udp closed) | C8, C28 |
| 12 | Anonymous FTP (extra) | Yes | C10 |
| 13 | RPC services exposed (extra) | Yes | C19 |
| 14 | Backdoored or outdated services (extra) | Yes (vsftpd 2.3.4, Samba 3.0.20, UnrealIRCd, bindshell) | C9, C16, C26 |
| 15 | Open DNS resolver (extra) | Yes | C23 |

**Result.** Of the 11 categories in the lab sheet, 6 were identified (items 1, 2, 3, 5, 7, 8). With the 4 extra findings (items 12 to 15) that makes **10 categories**. The IPv6 category was not tested; completing C27 would raise the count.

**Analysis.** Enumeration alone, with no exploitation, revealed several independent routes to full compromise of the target. The categories that were not found (SNMP, LDAP, IKE, NTP) are services Metasploitable 2 simply does not run, and each was tested and recorded as a negative result.

---

## 6. Summary of findings

| Area | Main finding | Challenges |
|---|---|---|
| Ports and services | 30 open TCP ports, mostly outdated software, plus a root shell on 1524 | C2, C16, C26 |
| Operating system | Linux 2.6 kernel, confirmed by TTL, nmap and a Wireshark packet | C5, C17, C24 |
| Users | 35 accounts listed through SMB and confirmed through SMTP; `msfadmin` and `user` are active; no lockout | C7, C11, C12, C22, C29 |
| Shares and files | `tmp` share anonymously writable; NFS exports `/` to everyone; anonymous FTP allowed | C10, C11, C13 |
| DNS | Zone transfer leaked 53 records; NSEC3 blocks zone walking; the target's BIND allows open recursion | C3, C15, C20, C23 |
| RPC | portmapper lists nfs, mountd, nlockmgr and status with their ports | C19 |
| Not present | SNMP, LDAP, NTP, finger, IKE | C4, C6, C8, C14, C18, C25, C28 |

---

## 7. Conclusion and recommendations

Enumeration turned a single IP address into a detailed map of the target: every user account, the shares, exact software versions and several serious misconfigurations. The biggest problems came from insecure defaults (NFS exporting `/`, null SMB sessions, SMTP VRFY, anonymous FTP, open DNS recursion) and from old or backdoored software (vsFTPd 2.3.4, Samba 3.0.20, the root shell). Using more than one tool and correlating the results (C22) made the findings more reliable and caught a false negative (C29).

| Area | Recommendation |
|---|---|
| Services | Remove what is not needed: the root shell (1524), telnet, r-services (512-514), IRC, distccd, Ruby DRb |
| Patching | Upgrade vsftpd, Samba, OpenSSH, Apache, BIND, MySQL, PostgreSQL and Tomcat |
| SMB | Disable null sessions and remove anonymous write access from `tmp` |
| Passwords | Set an account lockout threshold, enforce complexity and a longer minimum length |
| NFS | Never export `/`; restrict to named hosts with `ro,root_squash`; firewall ports 111 and 2049 |
| SMTP | `disable_vrfy_command = yes` and hide the version banner |
| DNS | Restrict recursion (`allow-recursion`) and zone transfers (`allow-transfer`) |
| FTP | Disable anonymous login and use SFTP |
| Network | Firewall databases, RMI, VNC and X11 from untrusted networks |

---

## 8. Limitations

- **One victim.** Almost everything was tested against Metasploitable 2. SNMP, LDAP, NTP, finger and IKE do not run on it, so those challenges show only that the service is closed.
- **Challenges not completed.** C21 (needs Active Directory) and C27 (IPv6) were not performed. C28 produced no output, and the second half of C5 (TTL of the Windows host) was blocked by the Windows firewall. In C8, `ntpq` was installed but not rerun, and in C24 the TTL and window size were read from the packet bytes.
- **Public targets.** The zone transfer and NSEC tests used `zonetransfer.me`, which is misconfigured on purpose, and the cache-snooping comparison used the public resolver 1.1.1.1.
- **Partial UDP coverage.** Only specific UDP ports were checked, not a full UDP scan.
- **Tool accuracy.** nmap's SMTP script gave a false negative (C29) and two tools disagreed on the minimum password length (C12).
- **No exploitation.** Vulnerabilities are inferred from versions, banners and configuration. None were exploited, and the NFS share was mounted read-only.
- **Snapshot in time.** Dynamic RPC ports and DHCP addresses can change after a reboot.

---

## 9. References

- Nmap Project. *Nmap Reference Guide.* https://nmap.org/book/man.html
- Nmap Project. *Nmap Scripting Engine documentation.* https://nmap.org/nsedoc/
- Rapid7. *Metasploitable 2.* https://docs.rapid7.com/metasploit/metasploitable-2/
- DigiNinja. *ZoneTransfer.me.* https://digi.ninja/projects/zonetransferme.php
- Portcullis Labs. *enum4linux.* https://labs.portcullis.co.uk/tools/enum4linux/
- Pentestmonkey. *smtp-user-enum.* https://pentestmonkey.net/tools/user-enumeration/smtp-user-enum
- Wireshark Foundation. *Wireshark documentation.* https://www.wireshark.org/docs/
- NIST NVD. *CVE-2011-2523 (vsftpd 2.3.4 backdoor).* https://nvd.nist.gov/vuln/detail/CVE-2011-2523
- NIST NVD. *CVE-2007-2447 (Samba usermap_script).* https://nvd.nist.gov/vuln/detail/CVE-2007-2447
- NIST NVD. *CVE-2010-2075 (UnrealIRCd backdoor).* https://nvd.nist.gov/vuln/detail/CVE-2010-2075
- IETF. *RFC 5936 - DNS Zone Transfer Protocol (AXFR).* https://www.rfc-editor.org/rfc/rfc5936
- IETF. *RFC 5155 - DNSSEC Hashed Authenticated Denial of Existence (NSEC3).* https://www.rfc-editor.org/rfc/rfc5155
- IETF. *RFC 8482 - Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY.* https://www.rfc-editor.org/rfc/rfc8482
