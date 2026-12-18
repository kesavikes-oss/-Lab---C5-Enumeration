# Lab C5: Enumeration

| | |
|---|---|
| **Name** | NUR AUNI NAJIHA BINTI MOHD ZAMRI |
| **Student ID** | 52215125840 |
| **Class** | L01-B04 |
| **Course** | IKB21403 Vulnerability Analysis |
| **Lab** | Chapter 5 – Enumeration (Individual) |
| **Submission due** | 18 December 2026 |

> **Scope and authorisation.** All active enumeration was run only against my own Metasploitable 2 VM (`192.168.56.103`) on an isolated VirtualBox Host-only network, plus my own Windows host for one TTL comparison. The DNS challenges used `zonetransfer.me`, a domain published for people to practise zone transfers on. I did not test any other system, and nothing was exploited.

## Table of Contents

1. [Introduction and Environment](#1-introduction-and-environment)
2. [Section A – Basic Enumeration](#2-section-a--basic-enumeration)
   - [Challenge 1 – NetBIOS Enumeration](#21-challenge-1--netbios-enumeration)
   - [Challenge 2 – Fast Nmap Scan](#22-challenge-2--fast-nmap-scan)
   - [Challenge 3 – DNS Records](#23-challenge-3--dns-records)
   - [Challenge 4 – SNMPwalk](#24-challenge-4--snmpwalk)
   - [Challenge 5 – TTL OS Fingerprinting](#25-challenge-5--ttl-os-fingerprinting)
   - [Challenge 6 – Anonymous LDAP Query](#26-challenge-6--anonymous-ldap-query)
   - [Challenge 7 – SMTP VRFY / EXPN](#27-challenge-7--smtp-vrfy--expn)
   - [Challenge 8 – NTP Enumeration](#28-challenge-8--ntp-enumeration)
   - [Challenge 9 – FTP Banner](#29-challenge-9--ftp-banner)
   - [Challenge 10 – Anonymous FTP Login](#210-challenge-10--anonymous-ftp-login)
3. [Section B – Intermediate Enumeration](#3-section-b--intermediate-enumeration)
   - [Challenge 11 – SMB NSE Enumeration](#31-challenge-11--smb-nse-enumeration)
   - [Challenge 12 – Enum4linux](#32-challenge-12--enum4linux)
   - [Challenge 13 – NFS Exports](#33-challenge-13--nfs-exports)
   - [Challenge 14 – SNMP NSE](#34-challenge-14--snmp-nse)
   - [Challenge 15 – DNS Zone Transfer](#35-challenge-15--dns-zone-transfer)
   - [Challenge 16 – Version Detection](#36-challenge-16--version-detection)
   - [Challenge 17 – OS Detection](#37-challenge-17--os-detection)
   - [Challenge 18 – Finger Enumeration](#38-challenge-18--finger-enumeration)
   - [Challenge 19 – RPC Info](#39-challenge-19--rpc-info)
   - [Challenge 20 – DNSSEC NSEC Enumeration](#310-challenge-20--dnssec-nsec-enumeration)
4. [Section C – Advanced Enumeration](#4-section-c--advanced-enumeration)
   - [Challenge 21 – Windapsearch LDAP](#41-challenge-21--windapsearch-ldap)
   - [Challenge 22 – Correlation Table](#42-challenge-22--correlation-table)
   - [Challenge 23 – DNS Cache Snooping](#43-challenge-23--dns-cache-snooping)
   - [Challenge 24 – Wireshark OS Detection](#44-challenge-24--wireshark-os-detection)
   - [Challenge 25 – IKE Scan VPN Fingerprinting](#45-challenge-25--ike-scan-vpn-fingerprinting)
   - [Challenge 26 – Full Enumeration Profile](#46-challenge-26--full-enumeration-profile)
   - [Challenge 27 – IPv6 Discovery](#47-challenge-27--ipv6-discovery)
   - [Challenge 28 – NTP Trace](#48-challenge-28--ntp-trace)
   - [Challenge 29 – SMTP Enumeration via Nmap](#49-challenge-29--smtp-enumeration-via-nmap)
   - [Challenge 30 – Final CTF Enumeration](#410-challenge-30--final-ctf-enumeration)
5. [Summary of Findings](#5-summary-of-findings)
6. [General Conclusion](#6-general-conclusion)
7. [Limitations](#7-limitations)
8. [References](#8-references)

---

## 1. Introduction and Environment

Enumeration is the stage after scanning, where I connect to the services I found and pull out as much detail as they will give: user names, shares, software versions, DNS records and system settings. In this lab I enumerated a Metasploitable 2 VM from Kali Linux and from my Windows laptop, and used a public practice domain for the DNS challenges. I attempted 28 of the 30 challenges.

| Section | Full results | Service not running | Not performed |
|---|---|---|---|
| A – Basic (1–10) | 1, 2, 3, 5, 7, 9, 10 | 4, 6, 8 | – |
| B – Intermediate (11–20) | 11, 12, 13, 15, 16, 17, 19 | 14, 18, 20 | – |
| C – Advanced (21–30) | 22, 23, 24, 26, 27, 29, 30 | 25 | 21, 28 |

**Most serious findings**

1. **NFS exports the entire file system (`/`) to every host.** Home directories and root's `.ssh` folder can be read without authentication (C13)
2. **vsftpd 2.3.4**, a known backdoored release, CVE-2011-2523 (C9, C16)
3. **Samba 3.0.20** with null sessions, CVE-2007-2447 (C11, C12)
4. **Root bindshell listening on port 1524** (C16, C26)
5. **All 35 user accounts leaked** through SMB and SMTP, with **no password lockout policy** (C11, C12, C22, C29)

| Role | Machine | IP Address |
|---|---|---|
| Attacker (Linux) | Kali Linux 2026.3 (VirtualBox) | `192.168.56.102` (eth1, Host-only) |
| Attacker (Windows) | Windows host laptop | `192.168.56.1` (Host-only adapter) |
| Victim | Metasploitable 2 (Ubuntu 8.04, kernel 2.6.24) | `192.168.56.103` |
| Public DNS target | `zonetransfer.me`, a deliberately vulnerable training domain | — |

- **Network:** VirtualBox Host-only network `192.168.56.0/24`. Kali also had a NAT adapter (eth0) for installing tools. Metasploitable was kept **off the internet**.
- **Tools:** nmap 7.99, nbtscan, nmblookup, nbtstat, dig, nslookup, dnsrecon, snmpwalk, ldapsearch, ntpq, nc, ftp, enum4linux, showmount, rpcinfo, finger, ike-scan, smtp-user-enum, Wireshark 4.6.6.

![setup metasploitable ifconfig](images/setup_metasploitable_ifconfig.png)

*Figure S1 – `ifconfig` on Metasploitable 2: `eth0` has `192.168.56.103` and IPv6 link-local `fe80::a00:27ff:fe08:c733`.*

![setup kali ip ping](images/setup_kali_ip_ping.png)

*Figure S2 – `ip a` on Kali shows `eth1` = `192.168.56.102`, and a ping to the target gets 3 replies with `ttl=64`.*

---

## 2. Section A – Basic Enumeration

### 2.1 Challenge 1 – NetBIOS Enumeration

```bash
nbtscan 192.168.56.103
nmblookup -A 192.168.56.103        # Kali
nbtstat -A 192.168.56.103          # Windows
```

![c01 nbtscan nmblookup](images/c01_nbtscan_nmblookup.png)

*Figure A1 – `nbtscan` and `nmblookup -A` on Kali list METASPLOITABLE, WORKGROUP and the <00>, <03>, <20> names.*

![c01 nbtstat windows](images/c01_nbtstat_windows.png)

*Figure A2 – `nbtstat -A` on Windows. Only the Host-only adapter (`192.168.56.1`) finds the target.*

**Findings:**

| Name | Code | Type | Meaning |
|---|---|---|---|
| METASPLOITABLE | `<00>` | Unique | Hostname |
| METASPLOITABLE | `<03>` | Unique | Messenger service |
| METASPLOITABLE | `<20>` | Unique | **File Server service (SMB enabled)** |
| ..__MSBROWSE__. | `<01>` | Group | Master Browser for the network |
| WORKGROUP | `<00>` | Group | Workgroup name |
| WORKGROUP | `<1d>` | Unique | Master Browser for WORKGROUP |
| WORKGROUP | `<1e>` | Group | Browser service elections |

The Windows `nbtstat` and Kali `nmblookup` results were identical.

**Interpretation:**

Without any credentials, NetBIOS revealed the hostname, the workgroup and that file sharing is enabled (`<20>`). That tells an attacker that SMB (ports 139/445) is the next thing to attack (C11, C12). Because the host is the Master Browser, it also keeps the list of other machines on the network.

**Limitation:**

The MAC address showed as `00:00:00:00:00:00` because Samba doesn't report the real hardware address over NetBIOS. The real MAC (`08:00:27:08:c7:33`) was confirmed with `ifconfig` and Nmap. On Windows, `nbtstat` only found the target through the Host-only adapter (`192.168.56.1`), and every other adapter returned "Host not found". That confirms NetBIOS only works within the local broadcast domain.

---

### 2.2 Challenge 2 – Fast Nmap Scan

```bash
nmap -F 192.168.56.103
```

![c02 nmap fast](images/c02_nmap_fast.png)

*Figure A3 – `nmap -F` finds 18 open TCP ports among the top 100.*

**Findings:**

**18 open TCP ports** out of the top 100: 21 (ftp), 22 (ssh), 23 (telnet), 25 (smtp), 53 (domain), 80 (http), 111 (rpcbind), 139 (netbios-ssn), 445 (microsoft-ds), 513 (login), 514 (shell), 2049 (nfs), 2121 (ccproxy-ftp), 3306 (mysql), 5432 (postgresql), 5900 (vnc), 6000 (X11), 8009 (ajp13). The other 82 ports were closed. MAC `08:00:27:08:C7:33` (Oracle VirtualBox).

**Interpretation:**

The host exposes a very large attack surface. Several services are insecure by design: Telnet (23) and FTP (21) send credentials in cleartext, and rlogin/rsh (513/514) use trust-based authentication. Databases (3306, 5432) and remote desktop services (5900, 6000) are reachable directly from the network. A hardened server would expose only the services it needs.

**Limitation:**

`-F` checks only 100 of 65,535 ports. The full scan in C26 found **30** open ports. Service names here are guessed from port numbers: 2121 is shown as "ccproxy-ftp", and C16 later identified it as ProFTPD 1.3.1.

---

### 2.3 Challenge 3 – DNS Records

```bash
nslookup zonetransfer.me
dig zonetransfer.me
dig MX zonetransfer.me
dig NS zonetransfer.me
dig AAAA zonetransfer.me +short
dig TXT zonetransfer.me +short
```

![c03 nslookup dig a](images/c03_nslookup_dig_a.png)

*Figure A4 – `nslookup` and `dig` return the A record `167.172.5.31` for zonetransfer.me.*

![c03 dig mx ns](images/c03_dig_mx_ns.png)

*Figure A5 – `dig MX` returns 7 Google mail servers and `dig NS` returns nsztm1 and nsztm2.digi.ninja.*

![c03 dig aaaa txt](images/c03_dig_aaaa_txt.png)

*Figure A6 – No AAAA record, and a TXT record with `google-site-verification`.*

**Findings:**

| Record | Value |
|---|---|
| A | `167.172.5.31` |
| AAAA | *(none)* |
| MX | 7 records: `ASPMX.L.GOOGLE.COM` (priority 0), `ALT1/ALT2.ASPMX.L.GOOGLE.COM` (10), `ASPMX2–5.GOOGLEMAIL.COM` (20) |
| NS | `nsztm1.digi.ninja`, `nsztm2.digi.ninja` |
| TXT | `google-site-verification=…` |

**Interpretation:**

Public DNS alone maps the organisation's external infrastructure. The A record gives the web server to scan. The MX and TXT records both show the domain uses **Google** services, which tells an attacker what a convincing phishing email would look like. The NS records identify the authoritative name servers, which are the target for the zone transfer in C15.

**Limitation:**

Answers were *non-authoritative* (served from the local resolver `172.20.10.1`'s cache). Only public records are visible, and internal hostnames need a zone transfer. Many resolvers block `ANY` queries (RFC 8482), so each record type was queried separately.

---

### 2.4 Challenge 4 – SNMPwalk

```bash
sudo nmap -sU -p161 192.168.56.103
snmpwalk -v1 -c public 192.168.56.103
```

![c04 snmp](images/c04_snmp.png)

*Figure A7 – 161/udp closed and `snmpwalk` times out.*

**Findings:**

Port **161/udp closed**. `snmpwalk` returned *"Timeout: No Response"*.

**Interpretation:**

No information leaked through SNMP, which is the secure outcome. If SNMP v1/v2c were enabled with the default `public` community string, anyone could read the OS version, network interfaces, uptime and running processes without authenticating.

**Limitation:**

SNMP isn't running on Metasploitable 2, so the leak couldn't be demonstrated. That would need a target with `snmpd` enabled.

---

### 2.5 Challenge 5 – TTL OS Fingerprinting

```cmd
ping 192.168.56.103            # from Windows
```
```bash
ping -c 3 192.168.56.1         # from Kali to the Windows host, for comparison
```

![c05 ping windows ttl64](images/c05_ping_windows_ttl64.png)

*Figure A8 – Ping from Windows to Metasploitable: TTL=64 (Linux).*

![c05 ping kali ttl128](images/c05_ping_kali_ttl128.png)

*Figure A9 – Ping from Kali to the Windows host: ttl=128 (Windows).*

**Findings:**

| Target | IP | TTL | OS guess | Actual OS | Correct? |
|---|---|---|---|---|---|
| Metasploitable 2 | 192.168.56.103 | **64** | Linux/Unix | Ubuntu 8.04 (Linux 2.6.24) | ✅ |
| Windows host | 192.168.56.1 | **128** | Windows | Windows 11 | ✅ |

**Interpretation:**

Each OS family uses a different default starting TTL (Linux 64, Windows 128, Cisco/BSD 255). A single ping is a quick, quiet way to guess the OS before running heavier scans. Testing a known Windows machine next to the Linux target showed the method works on this network. The result agrees with Nmap (C17), Wireshark (C24) and the login banner.

**Limitation:**

TTL drops by 1 at every router. Both hosts are 0 hops away, so the values here are exact. Administrators can change the default TTL, firewalls may block ICMP, and the method only identifies the OS family, not the version.

---

### 2.6 Challenge 6 – Anonymous LDAP Query

```bash
nmap -p389 192.168.56.103
ldapsearch -x -H ldap://192.168.56.103 -b "dc=example,dc=com"
```

![c06 ldap](images/c06_ldap.png)

*Figure A10 – 389/tcp closed and `ldapsearch` cannot contact the LDAP server.*

**Findings:**

Port **389/tcp closed**. `ldapsearch` returned *"Can't contact LDAP server (-1)"*.

**Interpretation:**

Anonymous LDAP enumeration wasn't possible. If LDAP were running with anonymous bind allowed, an attacker could read the whole directory (users, descriptions, group membership) without a password and use it for password spraying.

**Limitation:**

Metasploitable 2 doesn't run an LDAP server. Error `-1` means a connection failure, so the anonymous-bind policy itself couldn't be tested. A real result would need Windows Server AD or OpenLDAP.

---

### 2.7 Challenge 7 – SMTP VRFY / EXPN

```bash
nc 192.168.56.103 25
HELO test
VRFY root
VRFY msfadmin
VRFY fakeuser123
EXPN admin
QUIT
```

![c07 smtp vrfy](images/c07_smtp_vrfy.png)

*Figure A11 – Manual SMTP session: `VRFY root` and `VRFY msfadmin` return 252, `fakeuser123` returns 550, EXPN returns 502.*

**Findings:**

| Command | Response | Meaning |
|---|---|---|
| (banner) | `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` | Hostname, software and OS disclosed |
| `VRFY root` | `252 2.0.0 root` | ✅ User exists |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` | ✅ User exists |
| `VRFY fakeuser123` | `550 5.1.1 … User unknown in local recipient table` | ❌ Does not exist |
| `EXPN admin` | `502 5.5.2 Error: command not recognized` | EXPN disabled |

**Interpretation:**

The server gives a different reply for valid users (252) and invalid users (550), so anyone can confirm account names. Those names become targets for brute force on SSH, FTP and Telnet. EXPN is disabled, so mailing lists can't be expanded. C29 automates this test across all 35 accounts.

**Limitation:**

Only 3 names were tested by hand here. Postfix's 252 technically means "cannot verify, will attempt delivery", but the contrast with 550 makes the result conclusive.

---

### 2.8 Challenge 8 – NTP Enumeration

```bash
sudo nmap -sU -p123 192.168.56.103
ntpq -p 192.168.56.103
```

![c08 ntp](images/c08_ntp.png)

*Figure A12 – 123/udp closed and `ntpq` reports that ntpd is not running.*

**Findings:**

Port **123/udp closed**. `ntpq` returned *"Socket error; probably ntpd is not running"*.

**Interpretation:**

No time-server information leaked. An open NTP server can reveal upstream peers, stratum levels and internal IPs, and old servers that answer `monlist` can be abused for DDoS amplification.

**Limitation:**

Metasploitable 2 doesn't run `ntpd`, so the peer list couldn't be enumerated.

---

### 2.9 Challenge 9 – FTP Banner

```bash
nc 192.168.56.103 21
```

![c09 ftp banner](images/c09_ftp_banner.png)

*Figure A13 – FTP banner `220 (vsFTPd 2.3.4)`.*

**Findings:**

Banner: **`220 (vsFTPd 2.3.4)`**

**Interpretation:**

vsFTPd 2.3.4 is a known **backdoored** release (**CVE-2011-2523**, CVSS 9.8 Critical): the official download was compromised in 2011 and a hidden backdoor was added. A single banner grab, with no credentials, exposed a remote-root vulnerability. This shows why services shouldn't advertise their exact version.

**Limitation:**

Banners can be faked or hidden. The version was confirmed by `nmap -sV` (C16). The backdoor was not exploited, because this lab covers enumeration only.

---

### 2.10 Challenge 10 – Anonymous FTP Login

```bash
ftp 192.168.56.103
Name: anonymous
Password: (blank)
ftp> pwd
ftp> ls -la
ftp> bye
```

![c10 ftp anonymous](images/c10_ftp_anonymous.png)

*Figure A14 – Anonymous FTP login succeeds (`230 Login successful`) and the directory is empty.*

**Findings:**

Login as **`anonymous`** with a blank password succeeded (`230 Login successful`). The system type was reported as UNIX. The anonymous root `/` was **empty**, with permissions `drwxr-xr-x` owned by root (UID 0), so it is readable but not writable by anonymous users.

**Interpretation:**

Anonymous FTP lets anyone log in without credentials. The directory is empty and read-only, which limits the immediate impact, but any file placed there would be publicly exposed. FTP also sends all data, including credentials, in cleartext. Together with the vsFTPd 2.3.4 backdoor (C9), this service is high risk.

**Limitation:**

Write access was judged from the permissions shown, not by uploading a file.

---

## 3. Section B – Intermediate Enumeration

### 3.1 Challenge 11 – SMB NSE Enumeration

```bash
nmap --script smb-os-discovery -p445 192.168.56.103
nmap --script smb-enum-users -p445 192.168.56.103
nmap --script smb-enum-shares -p445 192.168.56.103
```

![c11 smb os discovery](images/c11_smb_os_discovery.png)

*Figure B1 – `smb-os-discovery`: Samba 3.0.20-Debian, computer name metasploitable.*

![c11 smb enum users 1](images/c11_smb_enum_users_1.png)

*Figure B2 – `smb-enum-users`, start of the list (backup, bin, bind, daemon…).*

![c11 smb enum users 2](images/c11_smb_enum_users_2.png)

*Figure B3 – `smb-enum-users`, middle of the list, including `msfadmin` as a normal (enabled) account.*

![c11 smb enum users 3](images/c11_smb_enum_users_3.png)

*Figure B4 – `smb-enum-users`, end of the list, including `user` as a normal (enabled) account.*

![c11 smb enum shares](images/c11_smb_enum_shares.png)

*Figure B5 – `smb-enum-shares` with a blank account: `tmp` and `IPC$` allow anonymous READ/WRITE.*

**Findings:**

- **OS discovery:** Unix, **Samba 3.0.20-Debian**. Computer name `metasploitable`, domain `localdomain`, FQDN `metasploitable.localdomain`.
- **Users:** over 35 accounts listed through an anonymous null session. **Active:** `msfadmin` (RID 3000) and `user` (RID 3002). The others are disabled system/service accounts.
- **Shares** (`account_used: <blank>`):

| Share | Type | Anonymous access |
|---|---|---|
| ADMIN$ | IPC | none |
| IPC$ | IPC | **READ/WRITE** |
| opt | Disk | none |
| print$ | Disk | none |
| tmp ("oh noes!") | Disk | **READ/WRITE** |

**Interpretation:**

Null sessions let anyone list every user account, which gives an attacker a ready-made username list. The `tmp` share is anonymously writable, so files could be uploaded to the server. Samba 3.0.20 is vulnerable to **CVE-2007-2447** (usermap_script command injection).

**Limitation:**

Samba shows Linux paths in Windows format (`C:\tmp` = `/tmp`). Write access was reported by Nmap, not tested by uploading.

---

### 3.2 Challenge 12 – Enum4linux

```bash
enum4linux -a 192.168.56.103 | tee enum4linux.txt
```

![c12 1](images/c12_1.png)

*Figure B6 – enum4linux: target information, workgroup, NetBIOS names and the null session check.*

![c12 2](images/c12_2.png)

*Figure B7 – enum4linux: OS information from srvinfo and the start of the user list.*

![c12 3](images/c12_3.png)

*Figure B8 – enum4linux: rest of the user list, with acb values.*

![c12 4](images/c12_4.png)

*Figure B9 – enum4linux: `user:[...]` list (35 accounts) and share enumeration.*

![c12 5](images/c12_5.png)

*Figure B10 – enum4linux: share mapping (only `tmp` is OK) and the start of the password policy.*

![c12 6](images/c12_6.png)

*Figure B11 – enum4linux: rest of the password policy (no lockout threshold) and the groups section.*

![c12 7](images/c12_7.png)

*Figure B12 – enum4linux: RID cycling with the domain SID, Administrator, Domain Admins and other accounts.*

![c12 8](images/c12_8.png)

*Figure B13 – enum4linux: end of RID cycling and "enum4linux complete".*

**Findings:**

| Category | Result |
|---|---|
| Session | Null session allowed (`username ''`, `password ''`) |
| Workgroup / Master | WORKGROUP / METASPLOITABLE |
| OS | Samba 3.0.20-Debian (srvinfo) |
| Users | **35 accounts**. Enabled (acb `0x10`): **msfadmin**, **user**. Disabled (acb `0x11`): the other 33 |
| Shares | print$, tmp, opt, IPC$, ADMIN$. Only **tmp** could be mapped and listed |
| Password policy | Min length 5 (rpcclient: 0), no history, no max age, **complexity disabled**, **lockout threshold: None** |
| Groups | Normal enumeration returned none. **RID cycling** revealed domain SID `S-1-5-21-1042354039-2475377354-766472396`, Administrator (500), Domain Admins (512), Domain Users (513), Domain Guests (514), and Unix groups |

**Interpretation:**

One unauthenticated scan gave everything needed for a password attack: every username, the two active accounts, and a policy with **no complexity and no lockout**, which allows unlimited guessing. The results match C11. RID cycling also showed that blocking group enumeration alone isn't enough, because SIDs can still be brute-forced.

**Limitation:**

The two policy tools reported different minimum lengths (5 vs 0). RID cycling only covered RIDs 500–550 and 1000–1050. Some `[E]` errors appeared, but the same data was obtained another way. enum4linux is very noisy and easy to detect.

---

### 3.3 Challenge 13 – NFS Exports

```bash
showmount -e 192.168.56.103
sudo mount -t nfs -o ro,nolock 192.168.56.103:/ /mnt/nfs
ls /mnt/nfs
ls /mnt/nfs/home
ls -la /mnt/nfs/root/.ssh
sudo umount /mnt/nfs
```

![c13 nfs](images/c13_nfs.png)

*Figure B14 – `showmount -e` shows `/ *`. A read-only mount lists the file system, `/home` and `/root/.ssh`, then it is unmounted.*

**Findings:**

`showmount -e` showed the **root file system `/` exported to all hosts (`*`)**. A **read-only** test mount confirmed the whole file system was readable without authentication, including home directories (`ftp`, `msfadmin`, `service`, `user`) and root's `.ssh` folder (`authorized_keys`, `known_hosts`). The share was unmounted afterwards.

**Interpretation:**

This is a **critical** misconfiguration. Any host on the network can browse the server's entire file system, including system configuration and users' home directories. The home directory names match the SMB accounts (C11, C12), a third independent confirmation of `msfadmin` and `user`. Root's SSH configuration being visible means the most privileged account's access settings are exposed.

**Limitation:**

The mount was read-only (`ro`) on purpose, so write access wasn't tested and nothing on the target was changed. Permissions seen through NFS depend on UID mapping.

---

### 3.4 Challenge 14 – SNMP NSE

```bash
sudo nmap -sU -p161 --script=snmp-sysdescr,snmp-processes 192.168.56.103
```

![c14 snmp nse](images/c14_snmp_nse.png)

*Figure B15 – SNMP NSE scripts: 161/udp closed, no output.*

**Findings:**

Port **161/udp closed**, and neither script returned output.

**Interpretation:**

Same as C4: SNMP isn't running, so no OS description or process list leaked.

**Limitation:**

NSE scripts only run against open ports. A target with `snmpd` running would be needed to demonstrate this.

---

### 3.5 Challenge 15 – DNS Zone Transfer

```bash
dig axfr zonetransfer.me @nsztm1.digi.ninja
dnsrecon -d zonetransfer.me -t axfr
```

![c15 dig axfr 1](images/c15_dig_axfr_1.png)

*Figure B16 – `dig axfr` against nsztm1.digi.ninja, first part of the zone.*

![c15 dig axfr 2](images/c15_dig_axfr_2.png)

*Figure B17 – `dig axfr`, end of the zone: `XFR size: 53 records`.*

![c15 dnsrecon 1](images/c15_dnsrecon_1.png)

*Figure B18 – `dnsrecon -t axfr`: "Zone Transfer was successful!!" on 81.4.108.41.*

![c15 dnsrecon 2](images/c15_dnsrecon_2.png)

*Figure B19 – `dnsrecon`: MX, AAAA, A and CNAME records from the transfer.*

![c15 dnsrecon 3](images/c15_dnsrecon_3.png)

*Figure B20 – `dnsrecon`: SRV, HINFO, RP, LOC, NAPTR, CERT and DNSKEY records, then the second server.*

![c15 dnsrecon 4](images/c15_dnsrecon_4.png)

*Figure B21 – `dnsrecon`: zone transfer from the second server (5.196.105.10).*

![c15 dnsrecon 5](images/c15_dnsrecon_5.png)

*Figure B22 – `dnsrecon`: end of the output, "Completed enumeration for domain".*

**Findings:**

`dig axfr` returned the **full zone, 53 records** (`XFR size: 53 records`). `dnsrecon` confirmed *"Zone Transfer was successful!!"* on **both** name servers (81.4.108.41 and 5.196.105.10). Notable records:

| Category | Records |
|---|---|
| Internal DNS | `internal` → `intns1` (81.4.108.41), `intns2` (5.196.105.10) |
| Offices | `dc-office` 143.228.181.132, `canberra-office` 202.14.81.230, `office` 4.23.39.254 |
| Remote access | `vpn` 174.36.59.154, `owa` 207.46.197.32 |
| Dev/test | `staging` (CNAME), `testing` |
| System info | `HINFO "Casio fx-700G" "Windows XP"` |
| People | `contact` TXT (name, phone, email), `RP robin` |
| Location | `LOC 53 20 56.558 N 1 38 33.526 W` |
| Test payloads | TXT records containing SQL injection, XSS and Shellshock strings |
| DNSSEC | DNSKEY algorithm `RSASHA1-NSEC3-SHA1` |

**Interpretation:**

Both name servers allow AXFR to anyone, so one query mapped the whole DNS zone, including hosts that normal lookups (C3) never showed. An attacker immediately gains new targets (VPN, OWA, office IPs, staging), internal naming conventions, and personal details for phishing. The payload records show that DNS data can be controlled by an attacker and must be sanitised by any tool that displays it.

**Limitation:**

zonetransfer.me is deliberately misconfigured for training, and most real servers block AXFR. Some records are intentionally fake.

---

### 3.6 Challenge 16 – Version Detection

```bash
nmap -sV 192.168.56.103
```

![c16 nmap sv](images/c16_nmap_sv.png)

*Figure B23 – `nmap -sV`: 23 open services with versions.*

**Findings:**

**23 open services** in the top 1,000 ports:

| Port | Service | Version |
|---|---|---|
| 21 | ftp | vsftpd 2.3.4 |
| 22 | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache httpd 2.2.8 (Ubuntu) DAV/2 |
| 111 | rpcbind | 2 (RPC #100000) |
| 139/445 | netbios-ssn | Samba smbd 3.X – 4.X |
| 512 | exec | netkit-rsh rexecd |
| 513 | login | OpenBSD or Solaris rlogind |
| 514 | shell | Netkit rshd |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| **1524** | **bindshell** | **Metasploitable root shell** |
| 2049 | nfs | 2-4 (RPC #100003) |
| 2121 | ftp | ProFTPD 1.3.1 |
| 3306 | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432 | postgresql | PostgreSQL DB 8.3.0 – 8.3.7 |
| 5900 | vnc | VNC (protocol 3.3) |
| 6000 | X11 | (access denied) |
| 6667 | irc | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180 | http | Apache Tomcat/Coyote JSP engine 1.1 |

Hostnames leaked: `metasploitable.localdomain`, `irc.Metasploitable.LAN`.

**Interpretation:**

Nearly every service is years out of date. The most severe are the **root bindshell on 1524** (unauthenticated root access), **vsftpd 2.3.4** (CVE-2011-2523), **Samba 3.0.20** (CVE-2007-2447) and **UnrealIRCd** (some 3.2.8.1 downloads were backdoored, CVE-2010-2075). With exact versions, an attacker can go straight to CVE and Exploit-DB. Five services missed by `-F` (512, 1099, 1524, 6667, 8180) were found, and port 2121 was correctly identified as ProFTPD.

**Limitation:**

Only the top 1,000 ports were scanned (see C26). Some detections are ranges (Samba "3.X–4.X") or have no version (UnrealIRCd). A version number alone doesn't prove a vulnerability, because patches may be backported.

---

### 3.7 Challenge 17 – OS Detection

```bash
sudo nmap -O 192.168.56.103
sudo nmap -O --osscan-guess 192.168.56.103
```

![c17 nmap os](images/c17_nmap_os.png)

*Figure B24 – `nmap -O`: Linux 2.6.X, OS details Linux 2.6.9 – 2.6.33, 1 hop.*

![c17 osscan guess](images/c17_osscan_guess.png)

*Figure B25 – `nmap -O --osscan-guess`: same result, no percentage (exact match).*

**Findings:**

Device type: general purpose. Running: **Linux 2.6.X**. OS details: **Linux 2.6.9 – 2.6.33**. CPE `cpe:/o:linux:linux_kernel:2.6`. Network distance: 1 hop. No accuracy percentage was shown, even with `--osscan-guess`, because Nmap found an **exact match**.

**Interpretation:**

The real kernel (**2.6.24-16-server**, from the login banner) falls within Nmap's range, and the result agrees with TTL (C5) and Wireshark (C24). A 2008-era kernel has many public local privilege-escalation vulnerabilities.

**Limitation:**

Nmap gives a version range, not an exact kernel. `-O` needs root and sends unusual packets that an IDS can detect. Service names in this scan are port-number guesses.

---

### 3.8 Challenge 18 – Finger Enumeration

```bash
nmap -p79 192.168.56.103
finger @192.168.56.103
```

![c18 finger](images/c18_finger.png)

*Figure B26 – 79/tcp closed and `finger` gets "Connection refused".*

**Findings:**

Port **79/tcp closed**. `finger` returned *"Connection refused"*.

**Interpretation:**

No user information leaked. If enabled, fingerd would reveal logged-in users, home directories and last-login times.

**Limitation:**

The service is disabled, so the leak couldn't be demonstrated.

---

### 3.9 Challenge 19 – RPC Info

```bash
rpcinfo -p 192.168.56.103
```

![c19 rpcinfo](images/c19_rpcinfo.png)

*Figure B27 – `rpcinfo -p`: portmapper, status, nfs, nlockmgr and mountd with their ports.*

**Findings:**

| Program | Service | Versions | UDP port | TCP port |
|---|---|---|---|---|
| 100000 | portmapper | 2 | 111 | 111 |
| 100003 | nfs | 2, 3, 4 | 2049 | 2049 |
| 100005 | mountd | 1, 2, 3 | 45271 | 53439 |
| 100021 | nlockmgr | 1, 3, 4 | 34766 | 43308 |
| 100024 | status | 1 | 60781 | 40655 |

**Interpretation:**

The portmapper lists every RPC service and its exact port, including high dynamic ports that C2 and C16 missed (the full scan in C26 later confirmed 40655, 43308 and 53439). It confirms the NFS setup behind C13, and NFS v2/v3 support adds weak IP-based authentication.

**Limitation:**

Only RPC services are shown. Dynamic ports change after a reboot.

---

### 3.10 Challenge 20 – DNSSEC NSEC Enumeration

```bash
sudo nmap -sSU -p53 --script dns-nsec-enum --script-args dns-nsec-enum.domains=zonetransfer.me nsztm1.digi.ninja
```

![c20 dnssec nsec](images/c20_dnssec_nsec.png)

*Figure B28 – `dns-nsec-enum`: "No NSEC records found".*

**Findings:**

*"No NSEC records found"*. Port 53/udp open, 53/tcp filtered.

**Interpretation:**

The zone is signed with **NSEC3** (DNSKEY `RSASHA1-NSEC3-SHA1`, C15), which hashes names so the zone can't be walked. The same zone is fully exposed through AXFR (C15), which shows DNSSEC protects against zone walking but not against a misconfigured zone transfer.

**Limitation:**

Only one NSEC3-signed domain was tested. NSEC3 hash cracking wasn't attempted. 53/tcp showing "filtered" differs from C15 and is probably due to remote firewall or rate limiting.

---

## 4. Section C – Advanced Enumeration

### 4.1 Challenge 21 – Windapsearch LDAP

**Result:** Not performed. Windapsearch needs an Active Directory domain controller and valid domain credentials. The target has no LDAP service (C6). Privileged group information (Domain Admins RID 512, Domain Users 513) was obtained through SMB RID cycling instead (C12).

---

### 4.2 Challenge 22 – Correlation Table

Built from C7, C11, C12, C13 and C29.

| Username | SMB NSE (C11) | enum4linux (C12) | SMTP VRFY (C7/C29) | NFS (C13) | Notes |
|---|---|---|---|---|---|
| **msfadmin** | ✅ enabled | ✅ acb 0x10 | ✅ 252 | ✅ `/home/msfadmin` | 4 sources, active. Top target |
| **user** | ✅ enabled | ✅ acb 0x10 | ✅ 252 | ✅ `/home/user` | 4 sources, active |
| **service** | ✅ disabled | ✅ acb 0x11 | ✅ 252 | ✅ `/home/service` | Has a home directory despite being disabled in Samba |
| **ftp** | ✅ disabled | ✅ acb 0x11 | ✅ 252 | ✅ `/home/ftp` | Linked to anonymous FTP (C10) |
| **root** | ✅ disabled | ✅ RID 1000 | ✅ 252 | ✅ `/root/.ssh` visible | Most privileged account |
| **postgres** | ✅ | ✅ "PostgreSQL administrator" | ✅ 252 | — | Matches PostgreSQL on 5432 |
| **mysql** | ✅ | ✅ "MySQL Server" | ✅ 252 | — | Matches MySQL on 3306 |
| **Administrator** | — | ✅ RID 500 (RID cycling) | — | — | Well-known account |

| Group | Source | Notes |
|---|---|---|
| Domain Admins (RID 512) | RID cycling (C12) | Privileged group exists |
| Domain Users (513), Domain Guests (514) | RID cycling (C12) | Default groups |
| adm, disk, kmem, dialout, cdrom… | RID cycling (C12) | Unix groups mapped into Samba |

**Interpretation:**

Four independent sources confirm the same accounts. `msfadmin` and `user` are active in every source, and with **no lockout policy** (C12) they are high-confidence brute-force targets. Service accounts match exposed database ports. Correlating sources also catches tool errors: Nmap's SMTP script found nothing (C29), but the other sources proved the accounts are real.

**Limitation:**

LDAP and SNMP couldn't be used as sources (not running). Matching is by username only, and real login ability wasn't tested.

---

### 4.3 Challenge 23 – DNS Cache Snooping

```bash
# Target BIND server
dig google.com @192.168.56.103 +norecurse
dig randomxyz12345abc.com @192.168.56.103 +norecurse
# Local resolver (hotspot)
dig google.com @172.20.10.1 +norecurse
dig randomxyz12345abc.com @172.20.10.1 +norecurse
dig randomxyz12345abc.com @172.20.10.1
dig randomxyz12345abc.com @172.20.10.1 +norecurse
```

![c23 metasploitable dns 1](images/c23_metasploitable_dns_1.png)

*Figure C1 – Target BIND, `google.com +norecurse`: ANSWER 0 and a referral to the root servers.*

![c23 metasploitable dns 2](images/c23_metasploitable_dns_2.png)

*Figure C2 – Target BIND, random domain `+norecurse`: ANSWER 0 and a root referral.*

![c23 hotspot 1](images/c23_hotspot_1.png)

*Figure C3 – Local resolver, `google.com +norecurse`: 6 A records with TTL 47 (cached).*

![c23 hotspot 2](images/c23_hotspot_2.png)

*Figure C4 – Local resolver, random domain `+norecurse`: NXDOMAIN after 392 ms.*

![c23 hotspot 3](images/c23_hotspot_3.png)

*Figure C5 – Local resolver, the random domain again with and without `+norecurse`: 32 ms and 24 ms.*

**Findings:**

| Server | Query | Status | Answer | Time | Result |
|---|---|---|---|---|---|
| 192.168.56.103 | google.com (RD=0) | NOERROR | 0, root referral | 8 ms | Not cached |
| 192.168.56.103 | random (RD=0) | NOERROR | 0, root referral | 4 ms | Not cached |
| 172.20.10.1 | google.com (RD=0) | NOERROR | **6 A records, TTL 47** | 76 ms | **Cached** |
| 172.20.10.1 | random (RD=0) | NXDOMAIN | 0 | **392 ms** | Resolver ignored RD=0 |
| 172.20.10.1 | random (RD=1) | NXDOMAIN | 0 | 32 ms | From cache |
| 172.20.10.1 | random (RD=0) | NXDOMAIN | 0 | 24 ms | From cache |

The target's replies carried the `ra` (recursion available) flag.

**Interpretation (snooping logic):**

`+norecurse` sets **RD=0**, which asks the server to answer **only from its cache**:
- **Answer returned** → the domain is cached, so a user of this resolver **recently visited it**.
- **No answer / referral** → not cached, so nobody asked recently.

The remaining TTL also shows **when** the lookup happened: google.com's TTL of 47 (normally 300) means it was looked up about 4 minutes earlier. By testing many domains (banks, antivirus vendors, partners), an attacker can learn an organisation's browsing habits and software without contacting any victim. The target's BIND 9.4.2 is an **open resolver** (`ra` flag), which makes it snoopable by anyone and usable for DNS amplification attacks.

**Limitation:**

The target has no internet access, so its cache was empty and could only show "not cached". The hotspot resolver is a simple forwarder that **ignored RD=0**, as the 392 ms response for an uncached name shows. Snooping only works reliably against resolvers that honour the RD flag. The original TTL of 300 is assumed.

---

### 4.4 Challenge 24 – Wireshark OS Detection

1. Captured on `eth1` with filter `ip.src == 192.168.56.103 && tcp.flags.syn == 1 && tcp.flags.ack == 1`
2. Triggered a connection: `nc -vz 192.168.56.103 22`

![c24 nc trigger](images/c24_nc_trigger.png)

*Figure C6 – `nc -vz 192.168.56.103 22` used to trigger the SYN/ACK.*

![c24 wireshark synack](images/c24_wireshark_synack.png)

*Figure C7 – Wireshark filtered to the target's SYN/ACK: `Win=5792`, `MSS=1460`.*

![c24 wireshark ip](images/c24_wireshark_ip.png)

*Figure C8 – IPv4 header: Time to Live 64, Don't Fragment set.*

![c24 wireshark tcp](images/c24_wireshark_tcp.png)

*Figure C9 – TCP header: flags SYN, ACK, window 5792, header length 40 bytes.*

**Findings:**

| Field | Value |
|---|---|
| Packet | `22 → 56886 [SYN, ACK]` |
| TTL | **64** |
| IP flags | 0x2, Don't Fragment |
| Window size | **5792** |
| MSS | 1460 |
| TCP header length | 40 bytes (20 bytes of options) |
| Options order | MSS, SACK permitted, Timestamps, NOP, Window scale (6) |

**Interpretation:**

This is **passive OS fingerprinting**: the OS is identified from how its TCP/IP stack builds packets. TTL 64 indicates Linux, and a window of 5792 (4 × 1448, i.e. MSS 1460 minus the 12-byte timestamp option) with this options order is typical of **Linux 2.6**. This agrees with C5, C17 and the real kernel 2.6.24. An attacker who can sniff traffic can fingerprint hosts without sending a single probe.

**Limitation:**

Window size and options can change with tuning or middleboxes, so this is an indicator, not proof. A connection was triggered to produce the packet, while truly passive fingerprinting waits for natural traffic.

---

### 4.5 Challenge 25 – IKE Scan VPN Fingerprinting

```bash
sudo nmap -sU -p500 192.168.56.103
sudo ike-scan 192.168.56.103
```

![c25 ike](images/c25_ike.png)

*Figure C10 – 500/udp closed and `ike-scan` returns 0 handshakes.*

**Findings:**

Port **500/udp (isakmp) closed**. ike-scan: **0 returned handshake, 0 returned notify**.

**Interpretation:**

No VPN service exists to fingerprint. Against a real gateway, ike-scan reveals the authentication type, encryption and hash algorithms. Aggressive Mode with PSK is especially risky, because the key's hash can be captured and cracked offline.

**Limitation:**

Metasploitable 2 has no IPsec VPN. NAT-T (UDP 4500) wasn't tested.

---

### 4.6 Challenge 26 – Full Enumeration Profile

```bash
sudo nmap -p- -sV -O 192.168.56.103 -oN full_profile.txt
```

![c26 full scan](images/c26_full_scan.png)

*Figure C11 – `nmap -p- -sV -O`: 30 open TCP ports, Linux 2.6.9 – 2.6.33.*

**Findings:**

**New ports compared with C16:** 3632 (distccd v1, GNU 4.2.4), 6697 (UnrealIRCd), 8787 (Ruby DRb RMI, Ruby 1.8), 40655 (status), 43308 (nlockmgr), 47870 (java-rmi), 53439 (mountd). **Total: 30 open TCP ports.**

#### Target profile: Metasploitable 2 (192.168.56.103)

| # | Area | Summary | Source |
|---|---|---|---|
| 1 | Open ports | 30 TCP ports, incl. telnet, r-services, databases, VNC/X11 and a root bindshell (1524) | C2, C16, C26 |
| 2 | OS fingerprint | Linux 2.6.x (actual 2.6.24). TTL 64, Window 5792 | C5, C17, C24, C27 |
| 3 | Service versions | vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, BIND 9.4.2, Samba 3.0.20, ProFTPD 1.3.1, MySQL 5.0.51a, PostgreSQL 8.3, UnrealIRCd, distccd 4.2.4, Tomcat/Coyote 1.1 | C9, C16, C26 |
| 4 | SMB users/shares | 35 users (active: msfadmin, user). tmp share anonymous R/W. No lockout, complexity disabled | C1, C11, C12 |
| 5 | DNS architecture | Target BIND 9.4.2 is an open resolver. Public test: A/MX/NS/TXT, AXFR leaked 53 records, NSEC3 stops walking | C3, C15, C20, C23 |
| 6 | LDAP users/groups | LDAP not running. Domain groups found through SMB RID cycling instead | C6, C12 |
| 7 | NFS exports | `/` exported to `*`, whole file system readable | C13, C19 |
| 8 | SNMP info | Not running (161/udp closed) | C4, C14 |
| 9 | NTP topology | Not running (123/udp closed) | C8 |
| 10 | RPC services | portmapper, nfs, mountd, nlockmgr, status (TCP + UDP) | C19, C26 |

**Interpretation (top risks):**

1. Root bindshell on 1524: unauthenticated root access *(Critical)*
2. vsftpd 2.3.4 backdoor, CVE-2011-2523 *(Critical)*
3. Samba 3.0.20, CVE-2007-2447 *(Critical)*
4. NFS `/` exported to everyone *(Critical)*
5. distccd and Ruby DRb exposed: remote code execution risk *(High)*
6. Username leakage (SMB, SMTP, NFS) with no lockout policy *(High)*
7. Cleartext services (telnet, FTP, r-services) and open DNS resolver *(Medium)*

**Limitation:**

UDP was only checked for specific ports, not fully scanned. LDAP, SNMP, NTP and IKE couldn't be profiled because they don't run on the target. DNS architecture was partly shown using a public training domain.

---

### 4.7 Challenge 27 – IPv6 Discovery

```bash
ping -6 -c 3 fe80::a00:27ff:fe08:c733%eth1
sudo nmap -6 -O fe80::a00:27ff:fe08:c733%eth1
```

![c27 ipv6](images/c27_ipv6.png)

*Figure C12 – IPv6 ping to `fe80::a00:27ff:fe08:c733%eth1` and `nmap -6 -O`: 4 open ports.*

**Findings:**

- IPv6 address: **`fe80::a00:27ff:fe08:c733`** (link-local), 3/3 replies, hop limit 64
- Open over IPv6: **22 (ssh), 53 (domain), 2121 (ftp), 5432 (postgresql)**
- OS: Linux 2.6.X (**2.6.18 – 2.6.34**)

**Interpretation:**

Only 4 of the 30 IPv4 services also listen on IPv6. If a firewall only filtered IPv4, these 4 would still be reachable. The address is built with **EUI-64** from the MAC (`08:00:27:08:c7:33` → flip bit, insert `ff:fe` → `0a00:27ff:fe08:c733`), so it reveals the hardware address and the VirtualBox vendor.

**Limitation:**

Only the link-local address was tested (local segment only, needs `%eth1`). No global IPv6 was configured. Nmap's IPv6 OS database is smaller than its IPv4 one.

---

### 4.8 Challenge 28 – NTP Trace

**Result:** Not performed. NTP isn't running on the target (123/udp closed, C8), so there's no time-server chain to trace.

---

### 4.9 Challenge 29 – SMTP Enumeration via Nmap

```bash
nmap -p25 --script=smtp-enum-users 192.168.56.103
nmap -p25 --script=smtp-open-relay 192.168.56.103
nmap -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={VRFY} 192.168.56.103
grep -oP 'user:\[\K[^\]]+' enum4linux.txt > users.txt
nmap -p25 --script=smtp-enum-users --script-args smtp-enum-users.methods={VRFY},userdb=users.txt 192.168.56.103
(echo "HELO test"; for u in $(cat users.txt) fakeuser123; do echo "VRFY $u"; sleep 0.2; done; echo "QUIT") | nc 192.168.56.103 25
smtp-user-enum -M VRFY -U users.txt -t 192.168.56.103
```

![c29 nmap smtp scripts](images/c29_nmap_smtp_scripts.png)

*Figure C13 – `smtp-enum-users` (default) fails on RCPT, and `smtp-open-relay` reports no open relay.*

![c29 nmap vrfy falseneg](images/c29_nmap_vrfy_falseneg.png)

*Figure C14 – `smtp-enum-users` with VRFY: "Couldn't find any accounts".*

![c29 nmap vrfy userlist](images/c29_nmap_vrfy_userlist.png)

*Figure C15 – Building `users.txt` from enum4linux and running the VRFY script again: still no accounts.*

![c29 vrfy loop](images/c29_vrfy_loop.png)

*Figure C16 – VRFY loop: 252 for all 35 users, 550 for `fakeuser123`.*

![c29 smtp user enum 1](images/c29_smtp_user_enum_1.png)

*Figure C17 – `smtp-user-enum -M VRFY`: scan settings and first results.*

![c29 smtp user enum 2](images/c29_smtp_user_enum_2.png)

*Figure C18 – `smtp-user-enum`: 35 results, all "exists".*

**Findings:**

| Test | Result |
|---|---|
| `smtp-enum-users` (default) | *"Method RCPT returned a unhandled status code"* |
| `smtp-enum-users` (VRFY, default list and 35-user list) | *"Couldn't find any accounts"* |
| VRFY loop (35 users + control) | **252 for all 35 users**, **550** for `fakeuser123` |
| `smtp-user-enum -M VRFY` | **35 results**, all "exists" (1 second) |
| `smtp-open-relay` | *"Server doesn't seem to be an open relay, all tests failed"* |

**Interpretation:**

The server leaks every local account through VRFY: 35 usernames confirmed in about 1 second, matching the SMB results (C11, C12) exactly. Nmap's script gave a **false negative** because it only treats `250` as success, while Postfix replies `252` for valid users. The vulnerability was still there, which shows why findings should be checked with more than one tool. The server is **not an open relay**, so it can't be used to send spam.

**Limitation:**

The username list came from SMB, so mail-only aliases wouldn't be found. The relay test was run from the local subnet.

---

### 4.10 Challenge 30 – Final CTF Enumeration

| # | Category | Found? | Evidence |
|---|---|---|---|
| 1 | OS: Linux | ✅ Linux 2.6 | C5, C17, C24, C27 |
| 2 | Dozens of open ports | ✅ 30 TCP | C26 |
| 3 | SMB guest/null login | ✅ Null session, tmp anon R/W | C11, C12 |
| 4 | SNMP public string | ❌ 161/udp closed | C4, C14 |
| 5 | DNS zone transfer | ✅ 53 records (zonetransfer.me) | C15 |
| 6 | LDAP anonymous bind | ❌ 389/tcp closed | C6 |
| 7 | NFS export | ✅ `/` to `*` | C13 |
| 8 | SMTP VRFY valid users | ✅ 35 users | C7, C29 |
| 9 | IKE PSK support | ❌ 500/udp closed | C25 |
| 10 | IPv6 responding | ✅ fe80::a00:27ff:fe08:c733 | C27 |
| 11 | NTP upstream | ❌ 123/udp closed | C8 |
| 12 | Vulnerable service versions | ✅ vsftpd 2.3.4, Samba 3.0.20, distccd, UnrealIRCd | C9, C16, C26 |
| 13 | Anonymous FTP | ✅ | C10 |
| 14 | RPC services exposed | ✅ 5 programs | C19 |
| 15 | Open DNS resolver / cache snooping | ✅ | C23 |

**Score: 11 categories identified** (7 of the 11 listed in the lab sheet, plus 4 additional).

**Interpretation:**

Enumeration alone, without any exploitation, found several independent paths to full compromise of the target. The 4 categories not identified (SNMP, LDAP, IKE, NTP) are services that don't exist on Metasploitable 2, and each was tested and documented as a negative finding.

**Limitation:**

Some categories need services the victim doesn't run. The zone transfer was shown on a public training domain, not on the victim.

---

## 5. Summary of Findings

| Area | Main finding | Challenges |
|---|---|---|
| Open ports and services | 30 open TCP ports, most of them outdated (vsftpd 2.3.4, Samba 3.0.20, OpenSSH 4.7p1, Apache 2.2.8, BIND 9.4.2) and a root bindshell on 1524 | C2, C16, C26 |
| Operating system | Linux 2.6 (real kernel 2.6.24), confirmed by TTL, Nmap, Wireshark and IPv6 | C5, C17, C24, C27 |
| Users | All 35 accounts listed through SMB and confirmed through SMTP VRFY. `msfadmin` and `user` are active. No lockout policy | C7, C11, C12, C22, C29 |
| Shares and files | SMB `tmp` share is anonymously writable. NFS exports `/` to every host. Anonymous FTP is allowed | C10, C11, C13 |
| DNS | Zone transfer leaked 53 records. NSEC3 stopped zone walking. The target's BIND is an open resolver | C3, C15, C20, C23 |
| RPC | portmapper lists nfs, mountd, nlockmgr and status with their ports | C19 |
| Not running | SNMP, LDAP, NTP, finger and IKE | C4, C6, C8, C14, C18, C25 |

---

## 6. General Conclusion

Enumeration turned a single IP address into a detailed attack map: every user account, file shares, exact software versions and serious misconfigurations. The most dangerous findings came from **insecure default configurations** (NFS exporting `/`, null SMB sessions, VRFY enabled, anonymous FTP, open DNS recursion) and **outdated or backdoored software** (vsftpd 2.3.4, Samba 3.0.20, the bindshell). Using several tools and correlating their results (C22) gave high-confidence findings and caught a tool false negative (C29).

**Recommendations**

| Area | Recommendation |
|---|---|
| Services | Remove unneeded services: bindshell (1524), telnet, r-services (512–514), IRC, distccd, Ruby DRb |
| Patching | Upgrade vsftpd, Samba, OpenSSH, Apache, BIND, MySQL, PostgreSQL and Tomcat |
| SMB | Disable null sessions (`restrict anonymous = 2`). Remove anonymous write from `tmp` |
| Passwords | Set an account lockout threshold, enforce complexity and a minimum length of 12+ |
| NFS | Never export `/`. Restrict exports to trusted hosts with `ro,root_squash`. Firewall 111/2049 |
| SMTP | `disable_vrfy_command = yes`. Hide version banners |
| DNS | Restrict recursion (`allow-recursion`) and zone transfers (`allow-transfer`) to trusted hosts |
| FTP | Disable anonymous login. Replace FTP with SFTP |
| IPv6 | Apply the same firewall rules to IPv6 (`ip6tables`), or disable IPv6 if it isn't used |
| Network | Firewall databases, RMI, VNC and X11 from untrusted networks |

---

## 7. Limitations

- **One victim machine.** Everything was tested against Metasploitable 2. SNMP, LDAP, NTP, finger and IKE do not run on it, so those challenges could only show that the service was closed. C21 and C28 were not performed for the same reason.
- **Public domain for DNS.** The zone transfer and NSEC challenges used `zonetransfer.me`, which is misconfigured on purpose. Real DNS servers normally block zone transfers.
- **Partial UDP coverage.** I only checked specific UDP ports (53, 123, 161, 500) and did not run a full UDP scan.
- **Tool accuracy.** Nmap's SMTP script gave a false negative (C29), and two tools disagreed on the minimum password length (C12). I confirmed results with more than one tool where I could.
- **No exploitation.** The vulnerabilities are identified from versions, banners and configuration. None of them were exploited, and the NFS share was mounted read-only.
- **Snapshot in time.** Dynamic RPC ports and DHCP addresses can change after a reboot, so these results describe the lab on the day I tested it.

---

## 8. References

- Nmap Project. *Nmap Reference Guide.* https://nmap.org/book/man.html
- Nmap Project. *Nmap Scripting Engine (NSE) documentation.* https://nmap.org/nsedoc/
- Nmap Project. *OS Detection.* https://nmap.org/book/man-os-detection.html
- Rapid7. *Metasploitable 2.* https://docs.rapid7.com/metasploit/metasploitable-2/
- DigiNinja. *ZoneTransfer.me.* https://digi.ninja/projects/zonetransferme.php
- Portcullis Labs. *enum4linux.* https://labs.portcullis.co.uk/tools/enum4linux/
- Pentestmonkey. *smtp-user-enum.* https://pentestmonkey.net/tools/user-enumeration/smtp-user-enum
- Wireshark Foundation. *Wireshark Documentation.* https://www.wireshark.org/docs/
- NIST NVD. *CVE-2011-2523 (vsftpd 2.3.4 backdoor).* https://nvd.nist.gov/vuln/detail/CVE-2011-2523
- NIST NVD. *CVE-2007-2447 (Samba usermap script).* https://nvd.nist.gov/vuln/detail/CVE-2007-2447
- NIST NVD. *CVE-2010-2075 (UnrealIRCd backdoor).* https://nvd.nist.gov/vuln/detail/CVE-2010-2075
- NIST NVD. *CVE-2004-2687 (distcc).* https://nvd.nist.gov/vuln/detail/CVE-2004-2687
- IETF. *RFC 5936 – DNS Zone Transfer Protocol (AXFR).* https://www.rfc-editor.org/rfc/rfc5936
- IETF. *RFC 5155 – DNSSEC Hashed Authenticated Denial of Existence (NSEC3).* https://www.rfc-editor.org/rfc/rfc5155
- IETF. *RFC 4291 – IP Version 6 Addressing Architecture (EUI-64).* https://www.rfc-editor.org/rfc/rfc4291
- IETF. *RFC 8482 – Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY.* https://www.rfc-editor.org/rfc/rfc8482
