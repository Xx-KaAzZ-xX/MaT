#!/usr/bin/python


#. Description: Script to mount and make a triage (MaT). The artifacts are exported into CSV files.


#. Requirements : 
#- hayabusa in the folder of the script
#- regripper in the folder of the script
#- analyzeMFT.py in the folder of the script
#- python-regristry : https://github.com/williballenthin/python-registry
#- and all libraries that are imported 
#- tabulate pour regipy


import platform
import pandas as pd
import argparse
import struct
import os
import requests
import logging
import ipaddress
import pytsk3
import re
import time
import xml.etree.ElementTree as ET
import yaml
import gzip
import base58
from bech32 import bech32_decode, convertbits
import json
import magic
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import ProcessPoolExecutor, as_completed
from queue import Queue
from threading import Lock
import threading
import hashlib,base58,binascii
import sha3 #for eth address verification
from tqdm import tqdm
import math
from collections import Counter
from bitcoinaddress import Address
import locale
import subprocess
import string
from mnemonic import Mnemonic
from collections import OrderedDict
#from tabulate import tabulate
from datetime import datetime, timedelta, timezone
import sys
import plistlib
from pathlib import Path
try:
    from Registry import Registry
except ImportError:
    print("You must install python-registry here : https://github.com/williballenthin/python-registry")
#from Evtx.Evtx import Evtx
from lxml import etree
import csv
import shutil
import glob
import sqlite3
import base64
from Crypto.Cipher import AES
#from crontab import CronSlices
# for full dump of registry key
from regipy.registry import RegistryHive

# Chemin vers le système de fichiers monté
script_name = sys.argv[0]


# Déclarer la variable globale pour le répertoire courant original
original_cwd_fd = None

def red(text):
    return f"\033[91m{text}\033[0m"

def green(text):
    return f"\033[92m{text}\033[0m"

def yellow(text):
    return f"\033[93m{text}\033[0m"



def chroot_and_run_command(mount_path, command):
    """Exécute une commande dans un environnement chrooté."""
    result = subprocess.run(
        ['chroot', mount_path, 'bash', '-c', command],
        capture_output=True, text=True
    )
    return result.stdout, result.stderr

def get_windows_timestamp(win_timestamp):
    # Date de référence pour les timestamps Windows : 1er janvier 1601
    windows_epoch = datetime(1601, 1, 1)

    # Le timestamp de Windows est en 100 nanosecondes, on le convertit en secondes
    seconds = win_timestamp / 10**7

    # On ajoute ces secondes à la date de référence
    final_date = windows_epoch + timedelta(seconds=seconds)

    return final_date

def get_system_info(mount_path):
    output_file = os.path.join(script_path, result_folder, "linux_system_info.csv")
    print(yellow(f"[!] Retrieving System information ..."))
    try:
        # Initialisation des valeurs par défaut
        last_update = ''
        installation_date = ''
        last_event = ''
        distro_version = ''
        
        # Get computer name from /etc/hostname
        hostname_file = os.path.join(mount_path, "etc/hostname")
        if os.path.exists(hostname_file):
            with open(hostname_file) as f:
                computer_name = f.read().strip()

        # Get distribution and version from /etc/os-release
        distro_file = os.path.join(mount_path, "etc/os-release")
        if os.path.exists(distro_file):
            with open(distro_file) as f:
                for line in f:
                    if line.startswith("ID="):
                        distro = line.strip().split("=")[1].strip('"')
                    elif line.startswith("VERSION_ID="):
                        distro_version = line.strip().split("=")[1].strip('"')

        # Extraction des DNS
        resolv_file = os.path.join(mount_path, "etc/resolv.conf")
        ntp_file = os.path.join(mount_path, "etc/ntp.conf")
        dns_server = []
        if os.path.exists(resolv_file):
            with open(resolv_file) as f:
                for line in f:
                    if line.startswith('nameserver'):
                        dns_server.append(line.split()[1])
        else:
            dns_server= "Unknown"

        # Extraction du serveur NTP
        ntp_server = None
        if os.path.exists(ntp_file):
            with open(ntp_file) as f:
                for line in f:
                    if line.startswith('server'):
                        ntp_server = line.split()[1]

        # Get installation_date
        passwd_file = os.path.join(mount_path, "etc/passwd")
        if os.path.exists(passwd_file):
            passwd_file_infos = os.stat(passwd_file)
            timestamp = passwd_file_infos.st_ctime
            installation_date = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))

        # Get last event
        last_event_log = os.path.join(mount_path, "var/log/syslog")
        if os.path.exists(last_event_log):
            last_log_infos = os.stat(last_event_log)
            timestamp = last_log_infos.st_mtime
            last_event = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
        else:
             #find the oldest write on /var/log
            last_event = 0
            latest_file = ""
            log_dir = os.path.join(mount_path, "var/log/")
            for root, dirs, files in os.walk(log_dir):
                for file in files:
                    path = os.path.join(root, file)
                    try:
                        mtime = os.path.getmtime(path)
                        if mtime > last_event:
                            last_event = mtime
                            latest_file = path
                    except:
                        continue
            last_event = (f"{datetime.fromtimestamp(last_event)}")

        # Get last update based on distro
        if distro in ["debian", "ubuntu", "kali"]:
            log_path = os.path.join(mount_path, "var/log/apt/history.log")
            if os.path.exists(log_path):
                with open(log_path, "r") as log_file:
                    for line in log_file:
                        if "Start-Date" in line:
                            date_str = line.split("Start-Date: ")[-1].strip()
                            last_update = datetime.strptime(date_str, "%Y-%m-%d  %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")

        elif distro in ["rhel", "centos", "fedora", "almalinux"]:
            log_path = os.path.join(mount_path, "var/log/yum.log")
            if os.path.exists(log_path):
                with open(log_path, "r") as log_file:
                    for line in log_file:
                        if "Updated" in line:
                            date_str = line[:15].strip()
                            last_update = datetime.strptime(date_str, "%b %d %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")

            if not last_update:
                # Fedora (and RHEL/AlmaLinux 8+) use DNF exclusively and never
                # write var/log/yum.log at all — fall back to dnf.rpm.log,
                # which keeps the same "%b %d %H:%M:%S ACTION package" format
                # for compatibility with older yum-log parsers.
                dnf_log_files = sorted(glob.glob(os.path.join(mount_path, "var/log/dnf.rpm.log*")))
                for dnf_log_file in dnf_log_files:
                    opener = gzip.open if dnf_log_file.endswith(".gz") else open
                    mode = 'rt' if dnf_log_file.endswith(".gz") else 'r'
                    with opener(dnf_log_file, mode, encoding='utf-8') as log_file:
                        for line in log_file:
                            if "INSTALLED" in line or "UPDATED" in line:
                                date_str = line[:15].strip()
                                try:
                                    last_update = datetime.strptime(date_str, "%b %d %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")
                                except ValueError:
                                    continue

        # Output results to CSV
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['computer_name', 'distro', 'distro_version', 'installation_date', 'ntp_server', 'dns_server', 'last_update', 'last_event']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerow({
                'computer_name': computer_name,
                'distro': distro,
                'distro_version': distro_version,
                'installation_date': installation_date,
                'ntp_server': ntp_server,
                'dns_server': dns_server,
                'last_update': last_update,
                'last_event': last_event
            })

        print(green(f"[+] System information has been written to {output_file}"))
        return computer_name

    except Exception as e:
        print(red(f"[-] An error occurred while gathering system information: {e}"))


def get_network_info(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_network_info.csv")
    syslog_file = os.path.join(mount_path, "var/log/syslog")
    csv_columns = ['computer_name', 'interface', 'ip_address', 'netmask', 'gateway']
    interfaces = []
    print(yellow("[!] Retrieving network configuration..."))

    interfaces_file = os.path.join(mount_path, "etc/network/interfaces")
    interfaces_d_dir = os.path.join(mount_path, "etc/network/interfaces.d")
    netplan_dir = os.path.join(mount_path, "etc/netplan/")
    redhat_ifcfg_dir = os.path.join(mount_path, "etc/sysconfig/network-scripts/")

    # --- interfaces ---
    if os.path.exists(interfaces_file):
        with open(interfaces_file) as f:
            current_entry = {}
            for line in f:
                line = line.strip()
                if line.startswith("iface"):
                    if current_entry:
                        interfaces.append(current_entry)
                    parts = line.split()
                    current_iface = parts[1]
                    current_entry = {
                        'computer_name': computer_name,
                        'interface': current_iface,
                        'ip_address': '',
                        'gateway': ''
                    }
                elif 'address' in line:
                    ip_str = line.split()[1]
                    try:
                        ip_obj = ipaddress.ip_interface(ip_str)
                        current_entry['ip_address'] = str(ip_obj.ip)
                        current_entry['netmask'] = f"/{ip_obj.network.prefixlen}"
                    except ValueError:
                        continue
            if current_entry:
                interfaces.append(current_entry)


        if os.path.isdir(interfaces_d_dir):
            for fname in os.listdir(interfaces_d_dir):
                path = os.path.join(interfaces_d_dir, fname)
                if os.path.isfile(path):
                    with open(path) as subf:
                        current_entry = {}
                        for line in subf:
                            line = line.strip()
                            if line.startswith("iface"):
                                if current_entry:
                                    interfaces.append(current_entry)
                                parts = line.split()
                                current_iface = parts[1]
                                current_entry = {
                                    'computer_name': computer_name,
                                    'interface': current_iface,
                                    'ip_address': '',
                                    'gateway': ''
                                }
                            elif 'address' in line:
                                ip_str = line.split()[1]
                                try:
                                    ip_obj = ipaddress.ip_interface(ip_str)
                                    current_entry['ip_address'] = str(ip_obj.ip)
                                    current_entry['netmask'] = f"/{ip_obj.network.prefixlen}"
                                except ValueError:
                                    continue
                        if current_entry:
                            interfaces.append(current_entry)

    # --- netplan ---
    if os.path.isdir(netplan_dir):
        for fname in os.listdir(netplan_dir):
            if fname.endswith(".yml") or fname.endswith(".yaml"):
                try:
                    with open(os.path.join(netplan_dir, fname)) as f:
                        config = yaml.safe_load(f)
                        net = config.get("network", {}).get("ethernets", {})
                        for iface, conf in net.items():
                            entry = {
                                'computer_name': computer_name,
                                'interface': iface,
                                'ip_address': '',
                                'netmask': '',
                                'gateway': ''
                            }
                            ipinfo = conf.get("addresses", [])
                            if ipinfo:
                                try:
                                    ip, mask = ipinfo[0].split("/")
                                    ipaddress.ip_address(ip)
                                    entry['ip_address'] = ip
                                    entry['netmask'] = mask
                                except:
                                    pass
                            routes = conf.get("routes", [])
                            for route in routes:
                                if route.get('to') == 'default':
                                    entry['gateway'] = route.get('via', '')
                            interfaces.append(entry)
                except Exception as e:
                    continue

    # --- RedHat ifcfg ---
    elif os.path.isdir(redhat_ifcfg_dir):
        for fname in os.listdir(redhat_ifcfg_dir):
            if fname.startswith("ifcfg-"):
                path = os.path.join(redhat_ifcfg_dir, fname)
                with open(path) as f:
                    entry = {
                        'computer_name': computer_name,
                        'interface': '',
                        'ip_address': '',
                        'netmask': '',
                        'gateway': ''
                    }
                    for line in f:
                        if line.startswith("DEVICE"):
                            entry['interface'] = line.split("=")[1].strip()
                        elif line.startswith("IPADDR"):
                            entry['ip_address'] = line.split("=")[1].strip()
                        elif line.startswith("NETMASK"):
                            entry['netmask'] = line.split("=")[1].strip()
                        elif line.startswith("GATEWAY"):
                            entry['gateway'] = line.split("=")[1].strip()
                    if entry['interface']:
                        interfaces.append(entry)

    # --- Écriture initiale ---
    if interfaces:
        os.makedirs(os.path.dirname(output_file), exist_ok=True)
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            for entry in interfaces:
                writer.writerow(entry)

        df = pd.read_csv(output_file)
        modified = False

        def is_valid_ip(ip):
            try:
                ipaddress.ip_address(ip)
                return True
            except:
                return False

        missing = df[df['ip_address'].isnull() | (df['ip_address'] == '') | (~df['ip_address'].apply(lambda x: is_valid_ip(str(x))))]

        if not missing.empty and os.path.isfile(syslog_file):
            with open(syslog_file, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()[::-1]

            for idx, row in missing.iterrows():
                iface = row['interface']
                for i, line in enumerate(lines):
                    if re.search(rf'DHCPREQUEST.*on {re.escape(iface)}\b', line, re.IGNORECASE):
                        for follow_line in lines[i:]:
                            if 'bound to' in follow_line or 'DHCPACK' in follow_line:
                                ip_match = re.search(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', follow_line)
                                if ip_match:
                                    df['ip_address'] = df['ip_address'].astype(str)
                                    df.at[idx, 'ip_address'] = ip_match.group()
                                    modified = True
                                    break
                        break

        if modified:
            df.to_csv(output_file, index=False)

        print(green(f"[+] Network information written to {output_file}"))

    else:
        print(red("[-] No network configuration found."))


    '''
    elif not interfaces:
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            cloud_init_file = os.path.join(mount_path, "var/log/cloud-init.log"
    '''
    
def get_users_and_groups(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "linux_users_and_groups.csv"
    users = []
    groups = []
    print(yellow("[!] Retrieving users & groups informations"))
    # Command to get users from /etc/passwd
    passwd_file = os.path.join(mount_path, "etc/passwd")
    group_file = os.path.join(mount_path, "etc/group")

    # Parse /etc/passwd to get users and their IDs
    with open(passwd_file, 'r') as passwd:
        for line in passwd:
            parts = line.strip().split(':')
            if len(parts) > 6:
                username = parts[0]
                uid = parts[2]
                gid = parts[3]
                user_info = {
                    'username': username,
                    'uid': uid,
                    'gid': gid,
                    'groups': []
                }
                users.append(user_info)

    # Parse /etc/group to get groups, group IDs, and members
    with open(group_file, 'r') as group:
        for line in group:
            parts = line.strip().split(':')
            if len(parts) > 3:
                groupname = parts[0]
                gid = parts[2]
                members = parts[3].split(',') if parts[3] else []
                groups.append({
                    'groupname': groupname,
                    'gid': gid,
                    'members': members
                })
                # Assign groups to users
                for user in users:
                    if user['username'] in members or user['gid'] == gid:
                        user['groups'].append(groupname)

    # Write to CSV
    with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
        fieldnames = ['computer_name', 'username', 'uid', 'gid', 'groups']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

        writer.writeheader()
        for user in users:
            writer.writerow({
                'computer_name': computer_name,
                'username': user['username'],
                'uid': user['uid'],
                'gid': user['gid'],
                'groups': ','.join(user['groups'])
            })

    print(green(f"Users and groups information written to {output_file}"))


def _check_tor_exonerator(ip, date_str):
    """Check if ip was a Tor exit node at date_str (YYYY-MM-DD) via ExoneraTor."""
    try:
        r = requests.get(
            f"https://metrics.torproject.org/exonerator.html?ip={ip}&timestamp={date_str}&lang=en",
            timeout=10,
        )
        if r.status_code == 200:
            return "Result is positive" in r.text
    except Exception:
        pass
    return False


def _enrich_single_ip(ip, date_str):
    """Return asn, country, ip_type, tor_exit for one external IP."""
    result = {"asn": "", "country": "", "ip_type": "unknown", "tor_exit": False}
    try:
        data = requests.get(f"https://api.ipapi.is?q={ip}", timeout=10).json()
        loc = data.get("location", {})
        if not isinstance(loc, dict):
            loc = {}

        # ipapi.is's unauthenticated free tier has been observed returning at
        # least 3 different shapes for the SAME fields (varies per request,
        # apparently by rate-limit tier), so "asn" and "company" must each be
        # handled as dict OR string OR absent:
        #   A) flat:   asn_num (int) / asn_org (str), company_name (str)
        #   B) flat:   asn (str, already "AS<num> <org>"), company (str, org name)
        #   paid) nested: asn: {"asn": <num>, "org": <str>, "type": <str>},
        #                 company: {"name": <str>, "type": <str>}
        asn_field = data.get("asn")
        if isinstance(asn_field, dict):
            asn_num = asn_field.get("asn") or asn_field.get("asn_num")
            asn_org = asn_field.get("org") or ""
            result["asn"] = f"AS{asn_num} {asn_org}".strip() if asn_num else ""
        elif isinstance(asn_field, str) and asn_field.strip():
            result["asn"] = asn_field.strip()
        else:
            asn_num = data.get("asn_num")
            asn_org = data.get("asn_org") or data.get("company_name") or ""
            result["asn"] = f"AS{asn_num} {asn_org}".strip() if asn_num else ""

        # country_code (paid/location) > cc (flat schema A) > full country
        # name (flat schema B, no code at all in that shape)
        result["country"] = loc.get("country_code", "") or data.get("cc", "") or data.get("country", "")

        company_field = data.get("company")
        company_type = company_field.get("type", "").lower() if isinstance(company_field, dict) else ""
        asn_type = asn_field.get("type", "").lower() if isinstance(asn_field, dict) else ""

        is_dc    = data.get("is_datacenter", False)
        is_tor   = data.get("is_tor",   False)
        is_vpn   = data.get("is_vpn",   False)
        is_proxy = data.get("is_proxy", False)
        if is_dc:
            result["ip_type"] = "datacenter"
        elif is_tor:
            result["ip_type"] = "tor"
        elif is_vpn:
            result["ip_type"] = "vpn"
        elif is_proxy:
            result["ip_type"] = "proxy"
        elif company_type == "isp" or asn_type == "isp":
            result["ip_type"] = "residential"
        elif company_type in ("hosting", "cloud"):
            result["ip_type"] = company_type
        else:
            result["ip_type"] = "unknown"
    except Exception:
        pass

    result["tor_exit"] = str(_check_tor_exonerator(ip, date_str))
    return result


def _enrich_connections_background(output_file):
    """Background thread: enrich linux_connections.csv or windows_connections.csv with asn/country/ip_type/tor_exit."""
    try:
        df = pd.read_csv(output_file)
        for col in ["asn", "country", "ip_type", "tor_exit"]:
            if col not in df.columns:
                df[col] = ""

        def _is_external(ip):
            try:
                obj = ipaddress.ip_address(str(ip).strip())
                return not (obj.is_private or obj.is_loopback or
                            obj.is_link_local or obj.is_unspecified)
            except Exception:
                return False

        # {ip: most_recent_date_str} pour les IPs externes uniquement
        ip_dates = {}
        for _, row in df.iterrows():
            ip = str(row.get("src_ip", "")).strip()
            if not _is_external(ip):
                continue
            try:
                dt = pd.to_datetime(str(row.get("connection_date", "")), errors="coerce")
                date_str = dt.strftime("%Y-%m-%d") if not pd.isna(dt) else datetime.now().strftime("%Y-%m-%d")
            except Exception:
                date_str = datetime.now().strftime("%Y-%m-%d")
            if ip not in ip_dates or date_str > ip_dates[ip]:
                ip_dates[ip] = date_str

        if not ip_dates:
            return

        # Enrichissement parallèle (10 workers max)
        ip_cache = {}
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {
                executor.submit(_enrich_single_ip, ip, date): ip
                for ip, date in ip_dates.items()
            }
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    ip_cache[ip] = future.result()
                except Exception:
                    ip_cache[ip] = {"asn": "", "country": "", "ip_type": "error", "tor_exit": "False"}

        # Mise à jour du dataframe
        for idx, row in df.iterrows():
            ip = str(row.get("src_ip", "")).strip()
            if ip in ip_cache:
                for col in ("asn", "country", "ip_type", "tor_exit"):
                    df.at[idx, col] = ip_cache[ip][col]

        df.to_csv(output_file, index=False)
        print(green(f"[+] IP enrichment complete → {output_file}"))

    except Exception as e:
        print(red(f"[-] IP enrichment background thread failed: {e}"))


def list_connections(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "linux_connections.csv"
    print(yellow("[!] Retrieving connection information..."))

    csv_columns = ['computer_name', 'connection_date', 'user', 'src_ip','source_file']
    # Ouvrir le fichier CSV pour écrire les informations
    with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0
        # Chemin vers les fichiers de log de connexion
        log_files_path = os.path.join(mount_path, "var/log")

        if not os.path.isdir(log_files_path):
            print(red(f"[-] Folder {log_files_path} doesn't exist."))
            return

        log_files = os.listdir(log_files_path)

        # Parcourir les fichiers de log pour récupérer les adresses IP
        for log_file in log_files:
            log_file_path = os.path.join(log_files_path, log_file)
            source_file=""

            # Traitement des fichiers auth.log ou secure.log
            if "auth.log" in log_file or "secure" in log_file:
                file_stat = os.stat(log_file_path)
                source_file = "auth.log"
                file_creation_year = time.localtime(file_stat.st_ctime).tm_year
                with open(log_file_path, encoding='ISO-8859-1') as file:
                    log_content = file.read()
                    for line in log_content.split("\n"):
                        if "sshd" in line and "Accepted" in line:
                            parts = line.split()
                            connection_date = " ".join(parts[0:3])  # Date de connexion
                            connection_date_with_year = f"{connection_date} {file_creation_year}"
                            user = parts[8]  # Utilisateur
                            src_ip = parts[10]  # IP source
                            counter += 1
                            writer.writerow({'computer_name': computer_name, 'connection_date': connection_date_with_year, 'user': user, 'src_ip': src_ip, 'source_file': source_file})
                                       # Traitement des fichiers wtmp (via la commande last)
            if "wtmp" in log_file:
                last_cmd = f"last -F -f {log_file_path}"
                result_last = subprocess.run(last_cmd, shell=True, capture_output=True, text=True)
                source_file = "wtmp"

                for line in result_last.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 10:
                        connection_date = " ".join(parts[4:8])  # Date de connexion
                        user = parts[0]  # Utilisateur
                        if user == "reboot":
                            #print("belek")
                            continue
                        src_ip = parts[2]
                        counter += 1
                        writer.writerow({'computer_name': computer_name, 'connection_date': connection_date, 'user': user, 'src_ip': src_ip, 'source_file': source_file})
        # Vérification de l'existence du dossier audit et recherche des fichiers audit.log
        audit_dir = os.path.join(log_files_path, "audit")
        #print(audit_dir)
        # Vérification de l'existence du dossier journalctl
        journal_dir = os.path.join(log_files_path, "journal")
        if os.path.isdir(audit_dir):
            audit_files = os.listdir(audit_dir)

            for audit_file in audit_files:
                if "audit.log" in audit_file:
                    source_file = "audit.log"
                    audit_file_path = os.path.join(audit_dir, audit_file)
                    zgrep_cmd = f"zgrep 'USER_LOGIN' {audit_file_path} | grep 'success'"
                    result_zgrep = subprocess.run(zgrep_cmd, shell=True, capture_output=True, text=True)

                    for line in result_zgrep.stdout.splitlines():
                        parts = line.split()
                        if "success" in parts:
                            connection_date = parts[0] + " " + parts[1]  # Date de connexion
                            user = parts[-4]  # Utilisateur
                            src_ip = parts[-1]  # IP source
                            counter += 1
                            writer.writerow({'computer_name': computer_name, 'connection_date': connection_date, 'user': user, 'src_ip': src_ip, 'source_file': source_file})
        if os.path.isdir(journal_dir):
            source_file = "journal_dir"
            #grep_cmd = f"journalctl -D {journal_dir} | grep 'Accepted'"
            #journalctl_cmd = ["journalctl", "-D", journal_dir, "--grep=Accepted", "--no-pager", "--output=short"]
            journalctl_cmd = f"journalctl -D {journal_dir} --grep=Accepted --no-pager --output=short-unix"
            result_cmd = subprocess.run(journalctl_cmd, shell=True, capture_output=True, text=True)
            for line in result_cmd.stdout.splitlines():
                parts = line.split()
                if "Accepted" in parts and "for" in parts:
                    try:
                        #connection_date = parts[0] + " " + parts[1] + " " + parts[2]
                        connection_timestamp = float(parts[0])
                        connection_date = datetime.fromtimestamp(connection_timestamp)
                        user_index = parts.index("for") + 1
                        ip_index = parts.index("from") + 1
                        user = parts[user_index]
                        src_ip = parts[ip_index]

                        writer.writerow({
                            'computer_name': computer_name,
                            'connection_date': connection_date,
                            'user': user,
                            'src_ip': src_ip,
                            'source_file': source_file
                        })
                        counter += 1
                    except Exception as e:
                        #print(red(f"Error retrieving connections : {e}"))
                        continue

    if counter >= 1:
        print(yellow(f"[!] Removing duplicates entries into {output_file}"))
        df = pd.read_csv(output_file)
        df = df.drop_duplicates(subset=['computer_name', 'connection_date', 'user', 'src_ip'])
        df.to_csv(output_file, index=False)
        print(green(f"Connections have been written into {output_file}"))
        enrich_thread = threading.Thread(
            target=_enrich_connections_background,
            args=(output_file,),
            daemon=False,   # non-daemon: the interpreter waits for it, a daemon
                             # thread gets killed mid-flight (before df.to_csv())
                             # as soon as the rest of the script finishes.
            name="ip-enrichment",
        )
        enrich_thread.start()
        print(yellow(f"[!] IP enrichment started in background (asn, country, ip_type, tor_exit)..."))
    else:
        print(yellow(f"[!] No connections has been found, {output_file} is empty"))


def list_installed_apps(mount_path, computer_name):
    distro_file = mount_path + "/etc/os-release"
    output_file = script_path + "/" + result_folder + "/linux_installed_apps.csv"
    print(yellow("[!] Retrieving installed apps..."))

    with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
        fieldnames = ['computer_name', 'package_name', 'install_date', 'version']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        counter = 0

        if os.path.exists(distro_file):
            with open(distro_file) as f:
                for line in f:
                    if line.startswith("ID="):
                        distro = line.strip().split("=")[1].strip('"')
                        break

            # Pour Debian/Ubuntu
            if distro in ["debian", "ubuntu", "kali"]:
                chroot_command_log = "zgrep 'install\\|upgrade' /var/log/dpkg.log* | sort"
                #chroot_command = "zgrep 'install' /var/log/dpkg.log* | sort | cut -f1,2,4 -d' '"
                result, _ = chroot_and_run_command(mount_path, chroot_command_log)
                #print(f"{result}")
                # Regex pour capturer le nom du paquet et la version
                date_pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"
                package_pattern = r"([a-zA-Z0-9\.\-]+):([a-zA-Z0-9\-\.]+) ([^\s]+)"

                if result:
                    for line in result.splitlines():
                        date_match = re.search(date_pattern, line)
                        if date_match:
                            install_date = date_match.group(1)
                        else:
                            install_date = None
                        after_date = line.split(" ", 2)[-1]  # Après la date et le statut
                        package_match = re.search(package_pattern, after_date)
                        if package_match:
                            package_name = package_match.group(1)
                            version = package_match.group(3)
                        else:
                            package_name = None
                            version = None

                        writer.writerow({
                            'computer_name': computer_name,
                            'package_name': package_name,
                            'install_date': install_date,
                            'version': version
                        })
                        counter += 1
                else:
                    print("No packages informations found in log files. Trying with dpkg tool...")
                    chroot_command_dpkg = 'dpkg -l | grep "ii"'
                    result, _ = chroot_and_run_command(mount_path, chroot_command_dpkg)
                    if result:
                        for line in result.splitlines():
                            package_name = line.split()[1]
                            version = line.split()[2]

                            writer.writerow({
                                'computer_name': computer_name,
                                'package_name': package_name,
                                'install_date': "Unknown",
                                'version': version
                            })
                            counter += 1
    
            # Pour RHEL/CentOS/Fedora/AlmaLinux
            elif distro in ["rhel", "centos", "fedora", "almalinux"]:
                chroot_command = "rpm -qa --queryformat '%{installtime:date} %{name}-%{version}-%{release}\n' | sort"
                result, _ = chroot_and_run_command(mount_path, chroot_command)

                if result:
                    for line in result.splitlines():
                        # %{installtime:date}'s field count depends on locale/rpm
                        # version (AM/PM and timezone may or may not be present),
                        # so fixed positional indices (parts[1:6]/parts[7]) break
                        # on some systems — the package token itself never
                        # contains whitespace, so it's reliably the last field;
                        # everything before it is the date, whatever its shape.
                        try:
                            parts = line.split()
                            if len(parts) < 2:
                                continue
                            package_name = parts[-1]
                            install_date = " ".join(parts[:-1])
                            writer.writerow({'computer_name' : computer_name, 'package_name': package_name, 'install_date': install_date})
                            counter += 1
                        except Exception as e:
                            print(red(f"[-] Error parsing rpm package line ({line!r}): {e}"))
                else:
                    print(yellow("[!] No RPM packages found, checking yum logs."))

                    # Lister les logs yum pour récupérer les infos d'installation
                    yum_log_path = os.path.join(mount_path, "var/log/yum.log*")
                    yum_log_files = glob.glob(yum_log_path)

                    if yum_log_files:
                        for log_file in yum_log_files:
                            if log_file.endswith(".gz"):
                                with gzip.open(log_file, 'rt', encoding='utf-8') as f:
                                    result_logs = f.read()
                                    for line in result_logs.splitlines():
                                        if "Updated" in line or "Installed" in line:
                                            parts = line.split()
                                            install_date = " ".join(parts[:3])
                                            package_name = parts[-1]
                                            writer.writerow({'computer_name' : computer_name, 'package_name': package_name, 'install_date': install_date})
                                            counter += 1
                            else:
                                with open(log_file, 'r', encoding='utf-8') as f:
                                    result_logs = f.read()
                                    for line in result_logs.splitlines():
                                        if "Updated" in line or "Installed" in line:
                                            parts = line.split()
                                            install_date = " ".join(parts[:3])
                                            package_name = parts[-1]
                                            writer.writerow({'computer_name' : computer_name, 'package_name': package_name, 'install_date': install_date})
                                            counter += 1
                    else:
                        print("No yum logs found.")

                    if counter == 0:
                        # Fedora (and RHEL/AlmaLinux 8+) use DNF exclusively and
                        # never write var/log/yum.log at all — fall back to
                        # dnf.rpm.log, same "%b %d %H:%M:%S ACTION package" format
                        # but with upper-case action keywords.
                        print(yellow("[!] No yum logs found, checking dnf logs."))
                        dnf_log_path = os.path.join(mount_path, "var/log/dnf.rpm.log*")
                        dnf_log_files = glob.glob(dnf_log_path)

                        if dnf_log_files:
                            for log_file in dnf_log_files:
                                if log_file.endswith(".gz"):
                                    with gzip.open(log_file, 'rt', encoding='utf-8') as f:
                                        result_logs = f.read()
                                else:
                                    with open(log_file, 'r', encoding='utf-8') as f:
                                        result_logs = f.read()
                                for line in result_logs.splitlines():
                                    if "INSTALLED" in line or "UPDATED" in line:
                                        parts = line.split()
                                        if len(parts) < 4:
                                            continue
                                        install_date = " ".join(parts[:3])
                                        package_name = parts[-1]
                                        writer.writerow({'computer_name' : computer_name, 'package_name': package_name, 'install_date': install_date})
                                        counter += 1
                        else:
                            print("No dnf logs found.")
            if counter >= 1:
                print(green(f"Linux installed apps informations have been written into {output_file}"))
            else:
                print(yellow(f"[!] {output_file} should be empty"))
        else:
            print(red("[-] Unknown distribution"))

def _extract_nginx_listen_port(content):
    """
    Extract the port from an nginx vhost's 'listen' directive, handling all
    its forms: 'listen 80;', 'listen 443 ssl;', 'listen 127.0.0.1:8080;',
    'listen [::]:80;', 'listen unix:/run/nginx.sock;'. A naive
    the naive "listen" + digits regex grabs the first digit run in the directive,
    which for 'listen 127.0.0.1:8080;' wrongly returns '127' (the IP's
    first octet) instead of the actual port 8080.
    """
    m = re.search(r'^\s*listen\s+([^;]+);', content, re.MULTILINE)
    if not m:
        return '80'
    listen_value = m.group(1).strip()
    if not listen_value:
        return '80'
    addr_part = listen_value.split()[0]   # drop trailing flags like "ssl"/"default_server"

    if addr_part.startswith('['):
        # IPv6 bracket form: "[::1]:8080" or bare "[::1]" (falls back to default port)
        ipv6_m = re.match(r'\[[0-9a-fA-F:]+\](?::(\d+))?', addr_part)
        if ipv6_m and ipv6_m.group(1):
            return ipv6_m.group(1)
        return '80'
    if addr_part.startswith('unix:'):
        return 'unix_socket'
    if ':' in addr_part:
        # "IP:PORT" or "hostname:PORT"
        port_candidate = addr_part.rsplit(':', 1)[-1]
        return port_candidate if port_candidate.isdigit() else '80'
    if addr_part.isdigit():
        return addr_part
    return '80'


def get_nginx_info(computer_name, mount_path):
    print(green(f"[+] Nginx webserver detected"))
    print(yellow(f"[!]Retrieving Nginx information..."))

    nginx_dir = os.path.join(mount_path, "etc/nginx") 
    output_file = os.path.join(script_path, result_folder, "linux_websites.csv")

    csv_columns = ['computer_name', 'website_name', 'website_root', 'listening_port', 'webserver', 'source_file']

    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()

            # --- sites-enabled ---
            sites_enabled_dir = os.path.join(nginx_dir, "sites-enabled")
            if os.path.exists(sites_enabled_dir):
                for vhost_file in os.listdir(sites_enabled_dir):
                    vhost_path = os.path.join(sites_enabled_dir, vhost_file)

                    if os.path.islink(vhost_path):
                        real_path = os.readlink(vhost_path)
                        real_path = os.path.join(mount_path, real_path.lstrip("/"))
                    else:
                        real_path = vhost_path

                    try:
                        with open(real_path, 'r', encoding='utf-8', errors='ignore') as vhost:
                            content = vhost.read()

                            server_name_match = re.search(r'^\s*server_name\s+([^;]+);', content, re.MULTILINE)
                            root_match = re.search(r'^\s*root\s+([^;]+);', content, re.MULTILINE)

                            if not (server_name_match or root_match):
                                continue

                            writer.writerow({
                                'computer_name': computer_name,
                                'website_name': server_name_match.group(1).strip() if server_name_match else 'unknown',
                                'website_root': root_match.group(1).strip() if root_match else 'unknown',
                                'listening_port': _extract_nginx_listen_port(content),
                                'webserver': 'nginx',
                                'source_file': real_path
                            })

                    except Exception as e:
                        print(red(f"[-] Failed to parse {vhost_file}: {e}"))

            # --- conf.d ---
            conf_d_dir = os.path.join(nginx_dir, "conf.d")
            if os.path.exists(conf_d_dir):
                for conf_file in os.listdir(conf_d_dir):
                    conf_path = os.path.join(conf_d_dir, conf_file)

                    if not os.path.isfile(conf_path):
                        continue

                    try:
                        with open(conf_path, 'r', encoding='utf-8', errors='ignore') as conf:
                            content = conf.read()

                            server_name_match = re.search(r'^\s*server_name\s+([^;]+);', content, re.MULTILINE)
                            root_match = re.search(r'^\s*root\s+([^;]+);', content, re.MULTILINE)

                            if not (server_name_match or root_match):
                                continue

                            writer.writerow({
                                'computer_name': computer_name,
                                'website_name': server_name_match.group(1).strip() if server_name_match else 'unknown',
                                'website_root': root_match.group(1).strip() if root_match else 'unknown',
                                'listening_port': _extract_nginx_listen_port(content),
                                'webserver': 'nginx',
                                'source_file': conf_path
                            })

                    except Exception as e:
                        print(red(f"[-] Failed to parse {conf_file}: {e}"))

    except Exception as e:
        print(red(f"[-] Error retrieving Nginx information: {e}"))

    print(green(f"[+] Nginx information have been written into {output_file}"))

def _extract_apache_listen_port(content):
    """
    Same bug/fix as _extract_nginx_listen_port() but for Apache's 'Listen'
    directive: 'Listen 80', 'Listen 12.34.56.78:80', 'Listen [::]:80'.
    Returns None (not '80') when no Listen directive is found, so the
    caller can fall back to <VirtualHost *:port> instead.
    """
    m = re.search(r'^\s*Listen\s+(\S+)', content, re.MULTILINE)
    if not m:
        return None
    addr_part = m.group(1).strip()

    if addr_part.startswith('['):
        ipv6_m = re.match(r'\[[0-9a-fA-F:]+\](?::(\d+))?', addr_part)
        return ipv6_m.group(1) if (ipv6_m and ipv6_m.group(1)) else None
    if ':' in addr_part:
        port_candidate = addr_part.rsplit(':', 1)[-1]
        return port_candidate if port_candidate.isdigit() else None
    if addr_part.isdigit():
        return addr_part
    return None


def get_apache_info(computer_name, mount_path):
    print(green(f"[+] Apache webserver detected"))
    print(yellow(f"[!] Retrieving Apache information..."))

    apache_dirs = [
        os.path.join(mount_path, "etc/apache2"),  # Debian/Ubuntu
        os.path.join(mount_path, "etc/httpd")     # CentOS/RHEL
    ]

    output_file = os.path.join(script_path, result_folder, "linux_websites.csv")
    csv_columns = ['computer_name', 'website_name', 'website_root', 'listening_port', 'webserver']

    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()

            for apache_dir in apache_dirs:
                if not os.path.exists(apache_dir):
                    continue

                # Debian/Ubuntu: /etc/apache2/sites-enabled/
                # CentOS/RHEL: /etc/httpd/conf.d/
                possible_conf_dirs = [
                    os.path.join(apache_dir, "sites-enabled"),
                    os.path.join(apache_dir, "conf.d"),
                    os.path.join(apache_dir, "vhosts.d")
                ]

                for conf_dir in possible_conf_dirs:
                    if not os.path.exists(conf_dir):
                        continue

                    conf_files = os.listdir(conf_dir)
                    for conf_file in conf_files:
                        conf_path = os.path.join(conf_dir, conf_file)

                        if os.path.islink(conf_path):
                            real_path = os.readlink(conf_path)
                            conf_path = os.path.join(mount_path, real_path.lstrip("/"))

                        try:
                            with open(conf_path, 'r', encoding='utf-8', errors='ignore') as conf:
                                content = conf.read()

                                # ServerName
                                server_name_match = re.search(r'^\s*ServerName\s+(.+)$', content, re.MULTILINE)
                                website_name = server_name_match.group(1).strip() if server_name_match else 'unknown'

                                # DocumentRoot
                                root_match = re.search(r'^\s*DocumentRoot\s+(.+)$', content, re.MULTILINE)
                                website_root = root_match.group(1).strip() if root_match else 'unknown'

                                # Port (Listen directive or <VirtualHost *:port>)
                                apache_port = _extract_apache_listen_port(content)
                                if apache_port is None:
                                    vh_match = re.search(r'<VirtualHost\s+\*:(\d+)>', content)
                                    listening_port = vh_match.group(1) if vh_match else '80'
                                else:
                                    listening_port = apache_port

                                writer.writerow({
                                    'computer_name': computer_name,
                                    'website_name': website_name,
                                    'website_root': website_root,
                                    'listening_port': listening_port,
                                    'webserver': 'apache'
                                })

                        except Exception as e:
                            print(red(f"[-] Failed to parse {conf_file}: {e}"))

    except Exception as e:
        print(red(f"[-] Error retrieving Apache information: {e}"))

    print(green(f"[+] Apache information has been written into {output_file}"))


def list_services(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_services.csv")
    init_path = os.path.join(mount_path, "usr/sbin/init")
    print(yellow("[!] Retrieving Services informations..."))
    counter = 0
    if os.path.exists(init_path):
        try:
            init_sys = os.path.basename(os.readlink(init_path))
        except:
            init_sys = os.path.basename(init_path)

        if init_sys == "systemd":
            chroot_command = "systemctl list-unit-files --type=service"
            stdout, stderr = chroot_and_run_command(mount_path, chroot_command)

            if stderr or not stdout:
                print(yellow("[!] systemctl failed, using filesystem fallback"))

                services = []

                wants_dirs = [
                    os.path.join(mount_path, "etc/systemd/system/multi-user.target.wants"),
                    os.path.join(mount_path, "etc/systemd/system"),
                    os.path.join(mount_path, "usr/lib/systemd/system"),
                    os.path.join(mount_path, "lib/systemd/system"),
                ]

                seen = set()

                for wants_dir in wants_dirs:
                    if not os.path.exists(wants_dir):
                        continue

                    for root, dirs, files in os.walk(wants_dir):
                        for file in files:
                            if not file.endswith(".service"):
                                continue

                            if file in seen:
                                continue

                            seen.add(file)

                            service_name = file
                            status = "enabled"

                            service_path = os.path.join(root, file)

                            # Détection enabled/disabled
                            if ".wants" not in root:
                                status = "available"

                            services.append((
                                computer_name,
                                service_name,
                                status,
                                status
                            ))

                            counter += 1

                            if "nginx" in service_name:
                                get_nginx_info(computer_name, mount_path)

                            if "apache2" in service_name or "httpd" in service_name:
                                get_apache_info(computer_name, mount_path)

                with open(output_file, mode='w', newline='') as csvfile:
                    csv_writer = csv.writer(csvfile)
                    csv_writer.writerow([
                        'computer_name',
                        'service_name',
                        'status',
                        'status_at_boot'
                    ])
                    csv_writer.writerows(services)

                if counter >= 1:
                    print(green(f"Services informations has been written into {output_file}."))
                else:
                    print(yellow(f"{output_file} must be empty."))

                return
            # Traitement de la sortie
            services = []
            for line in stdout.splitlines()[1:]:  # Ignorer l'en-tête
                parts = line.split()
                if len(parts) == 2:  # service_name, status
                    service_name = parts[0]
                    status = parts[1]
                    # Le statut au démarrage est généralement indiqué par la troisième colonne,
                    # si présente, sinon mettre une valeur par défaut ou gérer les erreurs.
                    services.append((computer_name, service_name, status))
                    counter += 1
                    if "nginx" in service_name:
                        get_nginx_info(computer_name, mount_path)

                elif len(parts) == 3:  # service_name, 8tatus, status_at_boot
                    service_name = parts[0]
                    status = parts[1]
                    # Le statut au démarrage est généralement indiqué par la troisième colonne,
                    # si présente, sinon mettre une valeur par défaut ou gérer les erreurs.
                    status_at_boot = parts[2] if len(parts) > 2 else "unknown"
                    services.append((computer_name, service_name, status, status_at_boot))
                    counter += 1
                    if "nginx" in service_name:
                        get_nginx_info(computer_name, mount_path)
                    if "apache2" in service_name or "httpd" in service_name:
                        get_apache_info(computer_name, mount_path)

            # Écrire dans le fichier CSV
            with open(output_file, mode='w', newline='') as csvfile:
                csv_writer = csv.writer(csvfile)
                csv_writer.writerow(['computer_name', 'service_name', 'status', 'status_at_boot'])  # En-tête
                csv_writer.writerows(services)
            if counter >= 1:
                print(green(f"Services informations has been written into {output_file}."))
            else:
                print(yellow(f"{output_file} must be empty."))
        else:
            print(yellow("Not managed by Systemd"))
    else:
        print(yellow("System is not managed by Systemd"))


def _parse_zsh_history(hist_file):
    """
    Parse a .zsh_history file, handling the EXTENDED_HISTORY format
    (': <epoch>:<elapsed>;<command>') and backslash-continued multi-line
    commands. Yields (timestamp, command) tuples; timestamp is "" when the
    line is not in extended-history format (SHARE_HISTORY/EXTENDED_HISTORY
    disabled).
    """
    pending_command = None
    pending_timestamp = ""
    for raw_line in hist_file:
        line = raw_line.rstrip("\n")
        if pending_command is not None:
            pending_command += "\n" + line
        else:
            m = re.match(r'^: (\d+):(\d+);(.*)$', line)
            if m:
                pending_timestamp = m.group(1)
                pending_command = m.group(3)
            else:
                pending_timestamp = ""
                pending_command = line

        if pending_command.endswith("\\"):
            pending_command = pending_command[:-1]
            continue

        yield pending_timestamp, pending_command
        pending_command = None
        pending_timestamp = ""

    if pending_command is not None:
        yield pending_timestamp, pending_command


def _escape_command_field(command):
    """
    Escape embedded newlines/carriage returns so a multi-line command (zsh
    continuation lines, heredocs, pasted multi-line snippets, ...) always
    stays on a single physical CSV line. The CSV itself stays RFC4180-valid
    either way (the field is quoted), but line-oriented log indexers that
    don't respect CSV quoting cut a raw newline into a broken record.
    """
    return command.replace('\r\n', '\\n').replace('\n', '\\n').replace('\r', '\\n')


def get_command_history(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_command_history.csv")
    print(yellow("[!] Retrieving command history ..."))
    csv_columns = ['computer_name', 'user', 'shell', 'timestamp', 'command']

    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()

            # Rechercher tous les dossiers "home" pour les utilisateurs
            home_dirs = glob.glob(os.path.join(mount_path, "home", "*"))
            home_dirs.append(os.path.join(mount_path, "root"))


            for home_dir in home_dirs:
                user = os.path.basename(home_dir)
                # Vérifier les fichiers d'historique de commandes
                for shell_history_file in ['.bash_history', '.zsh_history', '.sh_history']:
                    history_file_path = os.path.join(home_dir, shell_history_file)
                    shell = shell_history_file.replace("_history", "").replace(".", "")

                    if os.path.exists(history_file_path):
                        try:
                            with open(history_file_path, 'r', encoding='utf-8', errors='ignore') as hist_file:
                                if shell == "zsh":
                                    for raw_timestamp, command in _parse_zsh_history(hist_file):
                                        command = command.strip()
                                        if not command:
                                            continue
                                        command = _escape_command_field(command)
                                        timestamp = ""
                                        if raw_timestamp:
                                            try:
                                                timestamp = datetime.utcfromtimestamp(int(raw_timestamp)).strftime('%Y-%m-%d %H:%M:%S')
                                            except (ValueError, OverflowError, OSError):
                                                timestamp = ""
                                        writer.writerow({
                                            'computer_name': computer_name,
                                            'user': user,
                                            'shell': shell,
                                            'timestamp': timestamp,
                                            'command': command
                                        })
                                else:
                                    for command in hist_file:
                                        command = command.strip()
                                        if command:
                                            command = _escape_command_field(command)
                                            writer.writerow({
                                                'computer_name': computer_name,
                                                'user': user,
                                                'shell': shell,
                                                'timestamp': '',
                                                'command': command
                                            })
                        except Exception as file_error:
                            print(red(f"[-] Error reading {history_file_path}: {file_error}"))

    except Exception as e:
        print(red(f"[-] Error retrieving command history: {e}"))

    print(green(f"Command history has been written into {output_file}"))


def _parse_iptables_save_file(path, firewall_label, computer_name, mount_path, rules):
    """Parse an iptables-save format file (UFW .rules or iptables-persistent rules.v*)."""
    current_table = ""
    rel_path = path.replace(mount_path, "", 1)
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()

                if line.startswith("*"):
                    current_table = line[1:]
                    continue

                # Chain default policy: ":INPUT ACCEPT [0:0]"
                if line.startswith(":") and not line.startswith("::"):
                    parts = line[1:].split()
                    if len(parts) >= 2 and parts[1] not in ("-",):
                        rules.append({
                            "computer_name": computer_name,
                            "firewall": firewall_label,
                            "source_file": rel_path,
                            "table": current_table,
                            "chain": parts[0],
                            "protocol": "",
                            "policy": parts[1],
                            "src_ip": "",
                            "src_port": "",
                            "dest_ip": "",
                            "dest_port": "",
                            "raw_rule": line,
                        })
                    continue

                if not line.startswith("-A"):
                    continue

                chain   = re.search(r"-A (\S+)", line)
                proto   = re.search(r"-p (\S+)", line)
                policy  = re.search(r"-j (\S+)", line)
                src_ip  = re.search(r"-s (\S+)", line)
                dest_ip = re.search(r"-d (\S+)", line)
                sport   = re.search(r"--sport (\S+)", line)
                dport   = re.search(r"--dport (\S+)", line)

                rules.append({
                    "computer_name": computer_name,
                    "firewall": firewall_label,
                    "source_file": rel_path,
                    "table": current_table,
                    "chain":    chain.group(1)   if chain   else "",
                    "protocol": proto.group(1)   if proto   else "",
                    "policy":   policy.group(1)  if policy  else "",
                    "src_ip":   src_ip.group(1)  if src_ip  else "",
                    "src_port": sport.group(1)   if sport   else "",
                    "dest_ip":  dest_ip.group(1) if dest_ip else "",
                    "dest_port": dport.group(1)  if dport   else "",
                    "raw_rule": line,
                })
    except Exception as e:
        print(yellow(f"[!] Error reading {path}: {e}"))


def _parse_nftables_file(path, computer_name, mount_path, rules, _visited=None):
    """Best-effort parse of an nftables config file, following include directives."""
    if _visited is None:
        _visited = set()
    real = os.path.realpath(path)
    if real in _visited:
        return
    _visited.add(real)

    current_table = ""
    current_chain = ""
    brace_depth = 0
    rel_path = path.replace(mount_path, "", 1)
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line_s = line.strip()

                if not line_s or line_s.startswith("#") or line_s.startswith("flush") or line_s.startswith("#!/"):
                    continue

                # include "/etc/nftables/*.nft"
                include_m = re.match(r'^include\s+"([^"]+)"', line_s)
                if include_m:
                    pattern = include_m.group(1)
                    if pattern.startswith("/"):
                        abs_pattern = mount_path.rstrip("/") + pattern
                    else:
                        abs_pattern = os.path.join(os.path.dirname(path), pattern)
                    for inc in sorted(glob.glob(abs_pattern)):
                        print(yellow(f"[*] Parsing nftables include: {inc.replace(mount_path, '', 1)}"))
                        _parse_nftables_file(inc, computer_name, mount_path, rules, _visited)
                    continue

                # Table: "table inet filter {"
                table_m = re.match(r"^table\s+(\S+)\s+(\S+)", line_s)
                if table_m:
                    current_table = f"{table_m.group(1)} {table_m.group(2)}"
                    current_chain = ""
                    brace_depth = 0
                    continue

                # Chain: "chain input {"
                chain_m = re.match(r"^chain\s+(\S+)", line_s)
                if chain_m:
                    current_chain = chain_m.group(1)
                    brace_depth = 1
                    continue

                # Closing braces
                if line_s == "}":
                    if brace_depth > 0:
                        brace_depth -= 1
                        if brace_depth == 0:
                            current_chain = ""
                    else:
                        current_table = ""
                    continue

                # Default chain policy: "type filter hook input priority filter; policy drop;"
                if line_s.startswith("type ") and current_chain:
                    policy_m = re.search(r"policy\s+(accept|drop|reject|continue|return)", line_s, re.I)
                    if policy_m:
                        rules.append({
                            "computer_name": computer_name,
                            "firewall": "nftables",
                            "source_file": rel_path,
                            "table": current_table,
                            "chain": current_chain,
                            "protocol": "",
                            "policy": policy_m.group(1).lower(),
                            "src_ip": "",
                            "src_port": "",
                            "dest_ip": "",
                            "dest_port": "",
                            "raw_rule": line_s,
                        })
                    continue

                if not current_chain:
                    continue

                src_ip   = re.search(r"ip6?\s+saddr\s+(\S+)", line_s)
                dest_ip  = re.search(r"ip6?\s+daddr\s+(\S+)", line_s)
                proto    = re.search(r"\b(tcp|udp|icmp|icmpv6|sctp)\b", line_s)
                dport    = re.search(r"(?:tcp|udp)\s+dport\s+(\S+)", line_s)
                sport    = re.search(r"(?:tcp|udp)\s+sport\s+(\S+)", line_s)
                verdict  = re.search(r"\b(accept|drop|reject|return|jump\s+\S+|goto\s+\S+)\b", line_s, re.I)

                rules.append({
                    "computer_name": computer_name,
                    "firewall": "nftables",
                    "source_file": rel_path,
                    "table": current_table,
                    "chain": current_chain,
                    "protocol": proto.group(1)   if proto   else "",
                    "policy":   verdict.group(1) if verdict else "",
                    "src_ip":   src_ip.group(1)  if src_ip  else "",
                    "src_port": sport.group(1)   if sport   else "",
                    "dest_ip":  dest_ip.group(1) if dest_ip else "",
                    "dest_port": dport.group(1)  if dport   else "",
                    "raw_rule": line_s,
                })
    except Exception as e:
        print(yellow(f"[!] Error reading {path}: {e}"))


def get_firewall_rules(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_firewall_rules.csv")
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    csv_columns = ['computer_name', 'firewall', 'source_file', 'table', 'chain',
                   'protocol', 'policy', 'src_ip', 'src_port', 'dest_ip', 'dest_port', 'raw_rule']
    rules = []

    # --- UFW ---
    ufw_dir = os.path.join(mount_path, "etc", "ufw")
    if os.path.isdir(ufw_dir):
        for fname in os.listdir(ufw_dir):
            if fname.endswith(".rules"):
                path = os.path.join(ufw_dir, fname)
                print(yellow(f"[*] Parsing UFW: {fname}"))
                _parse_iptables_save_file(path, "ufw", computer_name, mount_path, rules)

    # --- iptables-persistent (Debian/Ubuntu) and sysconfig (RHEL/CentOS) ---
    iptables_candidates = [
        ("etc/iptables/rules.v4", "iptables"),
        ("etc/iptables/rules.v6", "ip6tables"),
        ("etc/sysconfig/iptables", "iptables"),
        ("etc/sysconfig/ip6tables", "ip6tables"),
    ]
    for rel, label in iptables_candidates:
        path = os.path.join(mount_path, rel)
        if os.path.isfile(path):
            print(yellow(f"[*] Parsing iptables-persistent: {rel}"))
            _parse_iptables_save_file(path, label, computer_name, mount_path, rules)

    # --- nftables ---
    # Entry points: main config + drop-in directories (include resolution handles the rest)
    nft_visited = set()
    nft_entry_points = []
    for candidate in ["etc/nftables.conf", "etc/nftables/main.nft"]:
        p = os.path.join(mount_path, candidate)
        if os.path.isfile(p):
            nft_entry_points.append(p)
    for nft_dir_name in ["etc/nftables.conf.d", "etc/nftables"]:
        nft_dir = os.path.join(mount_path, nft_dir_name)
        if os.path.isdir(nft_dir):
            for fname in sorted(os.listdir(nft_dir)):
                if fname.endswith(".conf") or fname.endswith(".nft"):
                    nft_entry_points.append(os.path.join(nft_dir, fname))
    for path in nft_entry_points:
        print(yellow(f"[*] Parsing nftables: {path.replace(mount_path, '', 1)}"))
        _parse_nftables_file(path, computer_name, mount_path, rules, nft_visited)

    if rules:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(rules)
        print(green(f"[+] {len(rules)} firewall rules written to {output_file}"))
    else:
        print(yellow(f"[!] No persistent firewall rules found."))
    


def get_browsing_history(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "browsing_history.csv")
    csv_columns = ['computer_name', 'source', 'user', 'url_title', 'link', 'visit_date']
    print(yellow(f"[!] Searching browsing history in {mount_path}"))

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0
        # Recherche recursive
        for root, dirs, files in os.walk(mount_path):
            # --- Firefox ---
            if "places.sqlite" in files:
                db_path = os.path.join(root, "places.sqlite")
                temp_file = "/tmp/places_firefox.sqlite"
                try:
                    shutil.copyfile(db_path, temp_file)
                    conn = sqlite3.connect(temp_file)
                    cursor = conn.cursor()
                    cursor.execute("""
                        SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date
                        FROM moz_places, moz_historyvisits
                        WHERE moz_places.id = moz_historyvisits.place_id
                    """)
                    for url, title, visit_time in cursor.fetchall():
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Firefox',
                            'user': root.split(os.sep)[-2] if len(root.split(os.sep)) > 1 else 'unknown',
                            'url_title': title,
                            'link': url,
                            'visit_date': convert_firefox_time(visit_time)
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(f"[-] Error processing {db_path}: {e}")

            # --- Chrome/Chromium ---
            if "History" in files:
                db_path = os.path.join(root, "History")
                temp_file = "/tmp/history_chrome.sqlite"
                try:
                    shutil.copyfile(db_path, temp_file)
                    conn = sqlite3.connect(temp_file)
                    cursor = conn.cursor()
                    cursor.execute("""
                        SELECT urls.url, urls.title, visits.visit_time
                        FROM urls, visits
                        WHERE urls.id = visits.url
                    """)
                    for url, title, visit_time in cursor.fetchall():
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Chrome',
                            'user': root.split(os.sep)[-2] if len(root.split(os.sep)) > 1 else 'unknown',
                            'url_title': title,
                            'link': url,
                            'visit_date': convert_chrome_time(visit_time)
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(f"[-] Error processing {db_path}: {e}")
    if counter > 1:
        print(green(f"[+] Browsing history has been written to {output_file}"))
    else:
        print(yellow(f"[!] No Browsing history found."))


def get_browsing_data(computer_name, mount_path):
    output_file = os.path.join(script_path, result_folder, "linux_browsing_data.csv")
    csv_columns = ['computer_name', 'source', 'user', 'ident', 'creds', 'platform', 'saved_date', 'source_file', 'profile']
    print(yellow("[!] Retrieving browsing datas"))

    counter = 0
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        for root, dirs, files in os.walk(mount_path):
            # heuristique utilisateur
            parts = root.split(os.sep)
            user = "unknown"
            if "home" in parts:
                idx = parts.index("home")
                if idx + 1 < len(parts):
                    user = parts[idx + 1]

            # ---- Chrome / Chromium ----
            if "Login Data" in files:
                chrome_login_path = os.path.join(root, "Login Data")
                temp_file = f"/tmp/login_chrome_{hash(chrome_login_path)}.sqlite"
                try:
                    shutil.copyfile(chrome_login_path, temp_file)
                    conn = sqlite3.connect(temp_file)
                    cursor = conn.cursor()

                    try:
                        cursor.execute("SELECT origin_url, username_value, password_value, date_created FROM logins")
                        for url, username, password, date_created in cursor.fetchall():
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': 'Chrome',
                                'user': user,
                                'ident': username or '',
                                'creds': password or '',  # chiffré
                                'platform': url or '',
                                'saved_date': convert_chrome_time(date_created) if date_created else '',
                                'source_file': chrome_login_path,
                                'profile': 'unknown'
                            })
                            counter += 1
                    except Exception as e:
                        print(yellow(f"[~] Skipping 'logins' table in {chrome_login_path}: {e}"))

                    try:
                        cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                        for url, username, update_time in cursor.fetchall():
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': 'Chrome (stats)',
                                'user': user,
                                'ident': username or '',
                                'creds': '',
                                'platform': url or '',
                                'saved_date': convert_chrome_time(update_time) if update_time else '',
                                'source_file': chrome_login_path,
                                'profile': 'unknown'
                            })
                            counter += 1
                    except:
                        pass

                    conn.close()
                except Exception as e:
                    print(red(f"[-] Error processing Chrome logins at {chrome_login_path}: {e}"))
            # ---- Firefox ----
            if "logins.json" in files:
                firefox_login_path = os.path.join(root, "logins.json")
                print(root)
                print(firefox_login_path)
                temp_file = f"/tmp/logins_firefox_{hash(firefox_login_path)}.json"
                try:
                    print(yellow("[!] Trying to decrypt Firefox credentials"))
                    # trouver le dossier racine "firefox"
                    firefox_root = firefox_login_path.split("firefox")[0] + "firefox"
                    print(firefox_root)
                    decrypt_script = os.path.join(os.path.dirname(__file__), "modules", "firefox_decrypt.py")
                    if os.path.exists(decrypt_script):
                        try:
                            # 1. Lister les profils
                            list_profiles = subprocess.run(
                                ["python3", decrypt_script, "-l", firefox_root],
                                capture_output=True, text=True
                            )
                    
                            if list_profiles.returncode != 0:
                                raise Exception(list_profiles.stderr.strip())
                    
                            profile_lines = [l for l in list_profiles.stdout.splitlines() if l.strip()]
                            nb_profiles = len(profile_lines)
                    
                            if nb_profiles == 0:
                                print(red("[-] No Firefox profiles found"))
                            else:
                                for idx in range(1, nb_profiles + 1):
                                    #print(yellow(f"[!] Decrypting profile {idx}/{nb_profiles}"))
                                    result = subprocess.run(
                                        ["python3", decrypt_script, "-n", "-c", str(idx), firefox_root],
                                        capture_output=True, text=True
                                    )
                    
                                    lines = result.stdout.splitlines()
                                    platform, ident, creds = "", "", ""
                                    for line in lines:
                                        if "Website:" in line:
                                            platform = line.split("Website:")[1].strip()
                                        elif "Username:" in line:
                                            ident = line.split("Username:")[1].strip(" '")
                                        elif "Password:" in line:
                                            creds = line.split("Password:")[1].strip(" '")

                                            writer.writerow({
                                                'computer_name': computer_name,
                                                'source': 'Firefox (decrypted)',
                                                'user': user,
                                                'ident': ident,
                                                'creds': creds,
                                                'platform': platform,
                                                'saved_date': '',  # firefox_decrypt ne donne pas la date
                                                'source_file': firefox_login_path,
                                                'profile': os.path.basename(root)
                                            })
                                            counter += 1

                        except Exception as e:
                            print(red(f"[-] Error decrypting with firefox_decrypt.py: {e}"))
                    else:
                        print(red(f"[-] firefox_decrypt.py is not in the current directory"))

                    ##mettre la référence chiffrée quand même
                    shutil.copyfile(firefox_login_path, temp_file)
                    with open(temp_file, 'r', encoding='utf-8') as jf:
                        data = json.load(jf)
                        logins = data.get('logins', [])
                        for entry in logins:
                            ts = entry.get('timeCreated')
                            saved = datetime.fromtimestamp(ts/1000).strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts, (int, float)) else ''
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': 'Firefox',
                                'user': user,
                                'ident': entry.get('usernameField', '') or entry.get('encryptedUsername', ''),
                                'creds': entry.get('passwordField', '') or entry.get('encryptedPassword', ''),  # chiffré
                                'platform': entry.get('hostname', ''),
                                'saved_date': saved,
                                'source_file': firefox_login_path,
                                'profile': 'default'
                            })
                            counter += 1

                except Exception as e:
                    print(red(f"[-] Error processing firefox browsing data: {e}"))




    if counter:
        print(green(f"[+] Browsing data written to {output_file} ({counter} rows)"))
    else:
        print(yellow(f"[!] No browsing data found, {output_file} should be empty"))


def get_linux_browsing_history(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "linux_browsing_history.csv"
    csv_columns = ['computer_name', 'source', 'user', 'url_title', 'link', 'search_date', 'source_file']
    print(yellow("[!] Retrieving browsing history"))
    counter = 0
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        users_dir = os.path.join(mount_path, 'home')

        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)

            # Recherche des fichiers places.sqlite sans chroot
            firefox_files = []
            chrome_files = []
            for root, dirs, files in os.walk(user_dir):
                for filename in files:
                    if filename == "places.sqlite":
                        rel_path = os.path.join(root, filename)
                        firefox_files.append(rel_path)
                    if filename == "History":
                        rel_path = os.path.join(root, filename)
                        chrome_files.append(rel_path)

            if not firefox_files:
                print(red(f"[-] No Firefox profile found for {user}."))

            if not chrome_files:
                print(red(f"[-] No Chrome profile found for {user}."))

            for firefox_file in firefox_files:
                temp_file = "/tmp/places_temp.sqlite"
                firefox_profile_file = os.path.join(mount_path, firefox_file)

                try:
                    shutil.copyfile(firefox_profile_file, temp_file)
                    print(yellow(f"[!] Copied Firefox history to temporary file: {temp_file}"))

                    conn = sqlite3.connect(temp_file)
                    cursor = conn.cursor()

                    cursor.execute("""
                        SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date
                        FROM moz_places, moz_historyvisits
                        WHERE moz_places.id = moz_historyvisits.place_id
                    """)
                    firefox_rows = cursor.fetchall()

                    for row in firefox_rows:
                        url, url_title, visit_time = row
                        visit_date = convert_firefox_time(visit_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Firefox',
                            'user': user,
                            'url_title': url_title,
                            'link': url,
                            'search_date': visit_date,
                            'source_file': firefox_file
                        })
                        counter += 1

                    conn.close()

                except Exception as e:
                    print(red(f"[-] Error processing Firefox history: {e}"))

                finally:
                    if os.path.exists(temp_file):
                        os.remove(temp_file)
                        print(yellow(f"[!] Temporary file {temp_file} has been deleted."))

            for chrome_file in chrome_files:
                if os.path.exists(chrome_file):
                    try:
                        conn = sqlite3.connect(chrome_file)
                        cursor = conn.cursor()
                        cursor.execute("SELECT urls.url, urls.title, visits.visit_time FROM urls, visits WHERE urls.id = visits.url")
                        for url, url_title, visit_time in cursor.fetchall():
                            visit_date = convert_chrome_time(visit_time)
                            writer.writerow({
                                'computer_name': computer_name, 'source': 'Chrome', 'user': user,
                                'link': url, 'url_title': url_title, 'search_date': visit_date, 'source_file': chrome_file
                            })
                            counter += 1
                        conn.close()
                    except Exception as e:
                        print(red(f"Error processing Chrome history: {e}"))
    if counter > 1:
        print(green(f"[+] Browsing history has been written into {output_file} ({counter} rows)"))



def get_linux_browsing_data(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "linux_browsing_data.csv"
    csv_columns = ['computer_name', 'source', 'user', 'ident', 'creds', 'platform', 'saved_date', 'source_file', 'profile']
    print(yellow("[!] Retrieving browsing data (saved logins)"))

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0

        users_dir = os.path.join(mount_path, 'home')
        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)

            # 1. Google Chrome logins
            chrome_login_path = os.path.join(user_dir, '.config/google-chrome/Default/Login Data')
            if os.path.exists(chrome_login_path):
                try:
                    conn = sqlite3.connect(chrome_login_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT origin_url, username_value, password_value, date_created FROM logins")
                    chrome_rows = cursor.fetchall()

                    for row in chrome_rows:
                        url, username, password, date_created = row
                        saved_date = convert_chrome_time(date_created)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Chrome',
                            'user': user,
                            'ident': username,
                            'creds': password,  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': saved_date
                        })
                        counter += 1
                    cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                    chrome_rows = cursor.fetchall()
                    for row in chrome_rows:
                        url, username, update_time = row
                        saved_date = convert_chrome_time(update_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Chrome (stats table)',
                            'user': "",
                            'ident': username,
                            'creds': "",  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': update_time
                        })
                        counter += 1
 

                    conn.close()
                except Exception as e:
                    print(red(f"[-] Error processing Chrome logins for user {user}: {e}"))

            # 2. Mozilla Firefox logins
            firefox_profile_dir = os.path.join(user_dir, '.mozilla/firefox')
            if os.path.exists(firefox_profile_dir):
                try:
                    for profile in os.listdir(firefox_profile_dir):
                        profile_dir = os.path.join(firefox_profile_dir, profile)
                        if os.path.isdir(profile_dir) and profile.endswith('.default-release'):
                            firefox_login_path = os.path.join(profile_dir, 'logins.json')
                            temp_file = f"/tmp/logins_firefox_{hash(firefox_login_path)}.json"
                            try:
                                print(yellow("[!] Trying to decrypt Firefox credentials"))
                                # trouver le dossier racine "firefox"
                                firefox_root = firefox_login_path.split("firefox")[0] + "firefox"
                                #print(firefox_root)
                                decrypt_script = os.path.join(os.path.dirname(__file__), "modules", "firefox_decrypt.py")

                                try:
                                    # 1. Lister les profils
                                    list_profiles = subprocess.run(
                                        ["python3", decrypt_script, "-l", firefox_root],
                                        capture_output=True, text=True
                                    )
                                
                                    if list_profiles.returncode != 0:
                                        raise Exception(list_profiles.stderr.strip())
                                
                                    profile_lines = [l for l in list_profiles.stdout.splitlines() if l.strip()]
                                    nb_profiles = len(profile_lines)
                                
                                    if nb_profiles == 0:
                                        print(red("[-] No Firefox profiles found"))
                                    else:
                                        for idx in range(1, nb_profiles + 1):
                                            #print(yellow(f"[!] Decrypting profile {idx}/{nb_profiles}"))
                                            result = subprocess.run(
                                                ["python3", decrypt_script, "-n", "-c", str(idx), firefox_root],
                                                capture_output=True, text=True
                                            )
                                
                                            lines = result.stdout.splitlines()
                                            platform, ident, creds = "", "", ""
                                            for line in lines:
                                                if "Website:" in line:
                                                    platform = line.split("Website:")[1].strip()
                                                elif "Username:" in line:
                                                    ident = line.split("Username:")[1].strip(" '")
                                                elif "Password:" in line:
                                                    creds = line.split("Password:")[1].strip(" '")

                                                    writer.writerow({
                                                        'computer_name': computer_name,
                                                        'source': 'Firefox (decrypted)',
                                                        'user': user,
                                                        'ident': ident,
                                                        'creds': creds,
                                                        'platform': platform,
                                                        'saved_date': '',  # firefox_decrypt ne donne pas la date
                                                        'source_file': firefox_login_path,
                                                        'profile': os.path.basename(root)
                                                    })
                                                    counter += 1

                                except Exception as e:
                                    print(red(f"[-] Error decrypting with firefox_decrypt.py: {e}"))

                                ##mettre la référence chiffrée quand même
                                shutil.copyfile(firefox_login_path, temp_file)
                                with open(temp_file, 'r', encoding='utf-8') as jf:
                                    data = json.load(jf)
                                    logins = data.get('logins', [])
                                    for entry in logins:
                                        ts = entry.get('timeCreated')
                                        saved = datetime.fromtimestamp(ts/1000).strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts, (int, float)) else ''
                                        writer.writerow({
                                            'computer_name': computer_name,
                                            'source': 'Firefox',
                                            'user': user,
                                            'ident': entry.get('usernameField', '') or entry.get('encryptedUsername', ''),
                                            'creds': entry.get('passwordField', '') or entry.get('encryptedPassword', ''),  # chiffré
                                            'platform': entry.get('hostname', ''),
                                            'saved_date': saved,
                                            'source_file': firefox_login_path,
                                            'profile': 'default'
                                        })
                                        counter += 1

                            except Exception as e:
                                print(red(f"[-] Error processing firefox browsing data: {e}"))

                except Exception as e:
                    print(red(f"[-] Error processing Firefox logins for user {user}: {e}"))
    if counter >= 1:
        print(green(f"Browsing data has been written into {output_file}"))
    else:
        print(yellow(f"No browsing data found, {output_file} should be empty"))
            
def parse_crontab_line(line, is_user_crontab=False):
    parts = line.split()
    if len(parts) < (6 if not is_user_crontab else 5):
        return None

    if is_user_crontab:
        # Crontab utilisateur : pas de champ pour l'utilisateur
        minute, hour, day, month, weekday = parts[:5]
        task = ' '.join(parts[5:])
        user_crontab = None  # Utilisateur déterminé hors de cette fonction
        schedule = " ".join(parts[:5])
    else:
        # /etc/crontab ou /etc/cron.d/ : champ utilisateur inclus
        minute, hour, day, month, weekday, user_crontab = parts[:6]
        task = ' '.join(parts[6:])
        schedule = " ".join(parts[:5])
        user_crontab = (parts[5])
    return schedule, task, user_crontab


def get_linux_admin_panel(mount_path, computer_name):
    """
    Detect known Linux hosting/admin control panels (VestaCP, HestiaCP, and
    the most common self-hosted/commercial panels) by looking for their
    configuration files, and record the associated log file when present.
    """
    print(yellow("[!] Looking for admin panel solutions ..."))
    output_file = os.path.join(script_path, result_folder, "linux_admin_panel.csv")
    csv_columns = ['computer_name', 'admin_panel_solution', 'admin_panel_configuration', 'admin_panel_log_filepath']

    admin_panels = [
        {
            "name": "VestaCP",
            "configs": ["usr/local/vesta/conf/vesta.conf"],
            "logs": ["usr/local/vesta/log/system.log", "usr/local/vesta/log/auth.log"],
        },
        {
            "name": "HestiaCP",
            "configs": ["usr/local/hestia/conf/hestia.conf"],
            "logs": ["usr/local/hestia/log/system.log", "usr/local/hestia/log/auth.log"],
        },
        {
            "name": "cPanel/WHM",
            "configs": ["var/cpanel/cpanel.config"],
            "logs": ["usr/local/cpanel/logs/error_log", "usr/local/cpanel/logs/access_log"],
        },
        {
            "name": "Plesk",
            "configs": ["etc/psa/psa.conf"],
            "logs": ["var/log/plesk/panel.log"],
        },
        {
            "name": "Webmin",
            "configs": ["etc/webmin/miniserv.conf"],
            "logs": ["var/webmin/miniserv.log"],
        },
        {
            "name": "ISPConfig",
            "configs": ["usr/local/ispconfig/server/lib/config.inc.php", "usr/local/ispconfig/interface/lib/config.inc.php"],
            "logs": ["usr/local/ispconfig/server/log/ispconfig.log", "var/log/ispconfig/cron.log"],
        },
        {
            "name": "DirectAdmin",
            "configs": ["usr/local/directadmin/conf/directadmin.conf"],
            "logs": ["var/log/directadmin/error.log", "usr/local/directadmin/data/admin/logs/error.log"],
        },
    ]

    detections = []
    try:
        for panel in admin_panels:
            config_found = ""
            for rel_config in panel["configs"]:
                candidate = os.path.join(mount_path, rel_config)
                if os.path.exists(candidate):
                    config_found = candidate
                    break

            if not config_found:
                continue

            log_found = ""
            for rel_log in panel["logs"]:
                candidate = os.path.join(mount_path, rel_log)
                if os.path.exists(candidate):
                    log_found = candidate
                    break

            print(green(f"[+] {panel['name']} admin panel detected"))
            detections.append({
                "computer_name": computer_name,
                "admin_panel_solution": panel["name"],
                "admin_panel_configuration": config_found,
                "admin_panel_log_filepath": log_found,
            })

        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(detections)

    except Exception as e:
        print(red(f"[-] Error retrieving admin panel information: {e}"))

    if detections:
        print(green(f"[+] Admin panel information has been written into {output_file}"))
    else:
        print(yellow("[!] No known admin panel solution detected"))


def get_linux_logs(mount_path, computer_name):
    """
    Dump the mounted image's systemd journal via `journalctl --root=<mount_path>`,
    in journalctl's default plain-text output (-o short) — the classic
    rsyslog-style line: "Mon DD HH:MM:SS <hostname> <program>[pid]: message".
    This is exactly what `journalctl -D journal/<folder>` prints with no -o
    flag, written to file as-is; journalctl already parses the binary
    .journal files for us, so there's nothing left to reimplement here.

    --root=<mount_path> makes journalctl treat the mounted image as the
    filesystem root and discover /var/log/journal/<machine-id>/*.journal
    under it by itself, instead of reading the analysis host's own journal.

    For Logstash, this needs a `grok` filter (e.g. the built-in
    %{SYSLOGLINE} pattern) rather than the `csv`/`json` filters used for
    the rest of this pipeline, since it's plain rsyslog-format text.
    """
    print(yellow("[!] Dumping systemd journal (journalctl --root) ..."))
    output_file = os.path.join(script_path, result_folder, "journalctl.log")

    journal_dir = os.path.join(mount_path, "var", "log", "journal")
    if not os.path.isdir(journal_dir):
        print(yellow(f"[!] No persistent journal at {journal_dir}, skipping (journalctl.log left empty)"))
        open(output_file, "w").close()
        return

    counter = 0
    try:
        # Force the C locale so timestamps/month names stay in the classic
        # English rsyslog form regardless of the analysis machine's own
        # locale — otherwise "Sep 18" can come out as "sept. 18" (or any
        # other language), breaking a standard %{SYSLOGTIMESTAMP} grok.
        env = dict(os.environ, LC_ALL="C", LC_TIME="C")
        proc = subprocess.Popen(
            ["journalctl", f"--root={mount_path}", "--no-pager", "--output=short-iso", "--all"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=env,
        )
        with open(output_file, "w", encoding="utf-8") as f:
            for line in proc.stdout:
                f.write(line)
                if line.strip():
                    counter += 1

        stderr_output = proc.stderr.read()
        proc.wait()
        if proc.returncode != 0 and counter == 0:
            print(red(f"[-] journalctl failed: {stderr_output.strip()}"))

    except FileNotFoundError:
        print(red("[-] journalctl not found — install systemd/systemd-journal-remote"))
        return
    except Exception as e:
        print(red(f"[-] Error dumping journal: {e}"))
        return

    if counter >= 1:
        print(green(f"[+] {counter} journal entries written to {output_file}"))
    else:
        print(yellow(f"[!] No journal entries found, {output_file} should be empty"))


def get_linux_mount_point(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_mount_points.csv")
    csv_columns = ['computer_name', 'partition', 'mount_point', 'filesystem_type', 'options']
    print(yellow("[!] Retrieving fstab mount points ..."))
    mount_points = []

    try:
        fstab_file = os.path.join(mount_path, "etc/fstab")
        if os.path.exists(fstab_file):
            with open(fstab_file, "r", errors="replace") as file:
                for line in file:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    fields = line.split()
                    if len(fields) < 4:
                        continue
                    partition, mount_point, filesystem_type, options = fields[0], fields[1], fields[2], fields[3]
                    mount_points.append({
                        "computer_name": computer_name,
                        "partition": partition,
                        "mount_point": mount_point,
                        "filesystem_type": filesystem_type,
                        "options": options
                    })
        else:
            print(red(f"[-] fstab not found at {fstab_file}"))

        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(mount_points)
    except Exception as e:
        print(red(f"Error : {e}"))

    print(green(f"Mount points saved to {output_file}"))


def get_linux_crontab(mount_path, computer_name):
    #output_file = os.path.join(script_path, result_folder, "linux_crontab.csv")
    script_path = os.path.dirname(os.path.realpath(__file__))
    output_file = script_path + "/" + result_folder + "/" + "linux_crontab.csv"
    csv_columns = ['computer_name', 'user', 'scheduled', 'task', 'source_file']
    print(yellow("[!] Retrieving crontab ..."))
    tasks = []
    
    try:
         
        users = [
        entry.split(':')[0] 
        for entry in open(mount_path + '/etc/passwd').readlines() 
        if int(entry.split(':')[2]) >= 1000 or entry.split(':')[0] == "root"
        ]
 

 # Parse /etc/crontab
        etc_crontab = os.path.join(mount_path, "etc/crontab")
        if os.path.exists(etc_crontab):
            with open(etc_crontab, "r") as file:
                for line in file:
                    if line.strip() and not line.startswith("#"):
                        parsed_schedule = parse_crontab_line(line)
                        if parsed_schedule:
                            schedule, task, user_crontab = parsed_schedule
                            tasks.append({
                                "computer_name": computer_name,
                                "user": user_crontab,  # Default user for /etc/crontab
                                "scheduled": schedule,
                                "task": task,
                                "source_file": "/etc/crontab"
                            })
    
    # Parse /etc/cron.d/
        cron_d_dir = os.path.join(mount_path, "etc/cron.d")
        if os.path.isdir(cron_d_dir):
            for file_name in os.listdir(cron_d_dir):
                cron_file = os.path.join(cron_d_dir, file_name)
                if os.path.isfile(cron_file):
                    with open(cron_file, "r") as file:
                        for line in file:
                            if line.strip() and not line.startswith("#"):
                                parsed_schedule = parse_crontab_line(line)
                                if parsed_schedule:
                                    schedule, task, user_crontab = parsed_schedule
                                    tasks.append({
                                        "computer_name": computer_name,
                                        "user": user_crontab,
                                        "scheduled": schedule,
                                        "task": task,
                                        "source_file": f"/etc/cron.d/{file_name}"
                                    })
    
    # Parse /etc/cron.{daily,weekly,monthly}
        cron_periodic_dirs = ["daily", "weekly", "monthly"]
        for period in cron_periodic_dirs:
            cron_dir = os.path.join(mount_path, f"etc/cron.{period}")
            if os.path.isdir(cron_dir):
                for script in os.listdir(cron_dir):
                    script_path = os.path.join(cron_dir, script)
                    if os.path.isfile(script_path):
                        tasks.append({
                            "computer_name": computer_name,
                            "user": user_crontab,
                            "scheduled": f"every {period}",
                            "task": script,
                            "source_file": f"/etc/cron.{period}/{script}"
                        })
    
    # Parse crontab for each user
        for user in users:
            user_crontab = os.path.join(mount_path, f"var/spool/cron/crontabs/{user}")
            if os.path.exists(user_crontab):
                with open(user_crontab, "r") as file:
                    for line in file:
                        if line.strip() and not line.startswith("#"):
                            parsed_schedule = parse_crontab_line(line)
                            #print(f"foobar {schedule}")
                            if parsed_schedule:
                                schedule, task, user_crontab = parsed_schedule
                                tasks.append({
                                    "computer_name" : computer_name,
                                    "user": user,
                                    "scheduled": schedule,
                                    "task": task,
                                    "source_file": user_crontab
                                })

    # Write tasks to CSV
        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(tasks)
    except Exception as e:
        print(red(f"Error : {e}"))

    print(green(f"Crontab entries saved to {output_file}"))

     

def get_linux_used_space(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_disk_usage.csv")
    csv_columns = ['computer_name', 'directory', 'percent_used']
    print(yellow("[!] Retrieving disk usage ..."))
    
    try:
        # Taille totale de la partition racine (en octets)
        total_size = shutil.disk_usage(mount_path).total

        # Ouvrir le fichier CSV pour écrire les résultats
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            chroot_command = "du -sb /*"
            result, _ = chroot_and_run_command(mount_path, chroot_command)
            excluded_dirs = {'dev', 'proc', 'sys', 'run'}
            lines = result.splitlines()
            for line in lines:
                bytes_size = line.split()[0]
                directory = line.split('/')[1]
                if directory in excluded_dirs:
                    continue
                percentage = (int(bytes_size) / total_size) * 100
                percentage_truncated = f"{percentage:.2f}"
                writer.writerow({
                    'computer_name': computer_name,
                    'directory': directory,
                    'percent_used' : percentage_truncated
                    })
        print(green(f"Disk usage information has been written to {output_file}"))
        
    except Exception as e:
        print(red(f"[-] An error occurred while gathering disk usage information: {e}"))


def _parse_metadata_v2(mount_path):
    """
    Parse /var/lib/docker/buildkit/metadata_v2.db.

    Les champs de chaque enregistrement sont des paires clé-valeur adjacentes
    dans la zone de données des pages feuilles BoltDB, lisibles sous la forme :
        cache.description{"value":"pulled from <url>"}
        cache.diffID{"value":"sha256:<hash>"}
        cache.createdAt{"value":<nanosecondes>}

    Retourne un dict : diffID (sha256:...) → {"url": str, "pull_time": str}
    Le lien avec un conteneur se fait via les diff_ids de l'imagedb.
    """
    result = {}
    try:
        candidates = [
            os.path.join(mount_path, "var", "lib", "docker", "buildkit", "metadata_v2.db"),
            os.path.join(mount_path, "data", "docker", "buildkit", "containerd-overlayfs", "metadata_v2.db"),
        ]
        db_path = next((p for p in candidates if os.path.exists(p)), None)
        if db_path is None:
            return result

        with open(db_path, "rb") as f:
            raw = f.read()

        content = raw.decode("latin-1")  # latin-1 : décodage sans erreur (octet → codepoint 1-1)

        desc_re = re.compile(r'cache\.description\{"value":"pulled from ([^"]+)"\}')
        diff_re = re.compile(r'cache\.diffID\{"value":"(sha256:[a-f0-9]{64})"\}')
        ts_re   = re.compile(r'cache\.createdAt\{"value":(\d+)\}')
        WINDOW  = 3000  # les champs d'un même enregistrement tiennent dans ~1 page (4 ko)

        for m in desc_re.finditer(content):
            try:
                url     = m.group(1)
                pos     = m.start()
                segment = content[max(0, pos - WINDOW) : pos + WINDOW]

                diff_m = diff_re.search(segment)
                if not diff_m:
                    continue
                diff_id = diff_m.group(1)

                pull_time = ""
                ts_m = ts_re.search(segment)
                if ts_m:
                    try:
                        ns = int(ts_m.group(1))
                        pull_time = (
                            datetime(1970, 1, 1) + timedelta(seconds=ns / 1e9)
                        ).strftime("%Y-%m-%dT%H:%M:%SZ")
                    except Exception:
                        pass

                result[diff_id] = {"url": url, "pull_time": pull_time}
            except Exception:
                continue

    except Exception:
        pass

    return result


def _get_image_info(docker_root, image_field, metadata_v2):
    """
    Lit l'imagedb pour un conteneur et retourne (image_url, build_time).

      docker_root  : racine des données Docker (var/lib/docker ou data/docker)
      image_field  : champ "Image" de config.v2.json, ex. "sha256:<hash>"
      metadata_v2  : dict retourné par _parse_metadata_v2()
    """
    try:
        if not image_field or ":" not in image_field:
            return "", ""

        algo, digest = image_field.split(":", 1)
        imagedb_path = os.path.join(
            docker_root, "image", "overlay2", "imagedb", "content", algo, digest
        )
        if not os.path.exists(imagedb_path):
            return "", ""

        with open(imagedb_path, "r", encoding="utf-8") as f:
            img_data = json.load(f)

        build_time = img_data.get("created", "")

        image_url = ""
        for diff_id in img_data.get("rootfs", {}).get("diff_ids", []):
            if diff_id in metadata_v2:
                image_url = metadata_v2[diff_id]["url"]
                break

        return image_url, build_time

    except Exception:
        return "", ""

# ─────────────────────────────────────────────────────────────────────────


def _collect_docker_containers(mount_path, computer_name):
    """Parse Docker containers from a mounted filesystem. Returns a list of row dicts.
    Handles both standard Linux layout (var/lib/docker) and Docker Desktop VHDX (data/docker)."""
    rows = []
    try:
        docker_root = None
        for candidate in (
            os.path.join(mount_path, "var", "lib", "docker"),
            os.path.join(mount_path, "data", "docker"),
            # Docker Desktop's "docker-desktop-data" WSL2 disk (docker_data.vhdx):
            # this distro exists solely to be bind-mounted as /var/lib/docker into
            # the "docker-desktop" engine distro, so ITS OWN filesystem root already
            # IS /var/lib/docker's content (containers/, image/, overlay2/... sit
            # directly at the mount root, with no var/lib/docker or data/docker prefix).
            mount_path,
        ):
            if os.path.isdir(os.path.join(candidate, "containers")):
                docker_root = candidate
                break
        if docker_root is None:
            return rows

        docker_containers_dir = os.path.join(docker_root, "containers")

        metadata_v2 = _parse_metadata_v2(mount_path)

        for container_id in os.listdir(docker_containers_dir):
            config_path = os.path.join(docker_containers_dir, container_id, "config.v2.json")
            if not os.path.isfile(config_path):
                continue
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)

                container_name  = data.get("Name", "").lstrip("/")
                container_state = data.get("State", {}).get("Running", "")
                container_ip    = ""
                networks = data.get("NetworkSettings", {}).get("Networks", {})
                for net_data in networks.values():
                    ip = net_data.get("IPAddress")
                    if ip:
                        container_ip = ip
                        break
                container_ports = ",".join(
                    data.get("Config", {}).get("ExposedPorts", {}).keys()
                ) if data.get("Config", {}).get("ExposedPorts") else ""
                container_logs = data.get("LogPath", "") or ""
                if container_logs:
                    container_logs = os.path.join(mount_path, container_logs.lstrip("/"))
                mounts  = data.get("MountPoints", {})
                volumes = ",".join([m.get("Source", "") for m in mounts.values() if "Source" in m])
                graphdriver = data.get("GraphDriver", {})
                graph_data  = graphdriver.get("Data", {})
                merged_dir  = graph_data.get("MergedDir", "")
                if merged_dir:
                    if merged_dir.startswith("/var/lib/docker") or merged_dir.startswith("/data/docker"):
                        overlay_directory = os.path.join(mount_path, merged_dir.lstrip("/"))
                    else:
                        overlay_directory = merged_dir
                else:
                    overlay_directory = "Unknown"

                image_url, build_time = _get_image_info(
                    docker_root, data.get("Image", ""), metadata_v2
                )

                rows.append({
                    "computer_name":     computer_name,
                    "container_name":    container_name,
                    "container_state":   container_state,
                    "container_ip":      container_ip,
                    "exposed_ports":     container_ports,
                    "volumes":           volumes,
                    "container_logs":    container_logs,
                    "overlay_directory": overlay_directory,
                    "image_url":         image_url,
                    "build_time":        build_time,
                })
            except Exception as e:
                print(red(f"[-] Error processing container {container_id}: {e}"))
    except Exception as e:
        print(red(f"[-] Error collecting docker containers: {e}"))
    return rows


def get_linux_docker(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "linux_docker.csv")
    csv_columns = [
        'computer_name', 'container_name', 'container_state', 'container_ip',
        'exposed_ports', 'volumes', 'container_logs', 'overlay_directory',
        'image_url', 'build_time',
    ]
    print(yellow("[!] Retrieving docker containers information..."))
    try:
        rows = _collect_docker_containers(mount_path, computer_name)
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
        if rows:
            print(green(f"Dockers data has been written into {output_file}"))
        else:
            print(yellow(f"No dockers data found, {output_file} should be empty"))
    except Exception as e:
        print(red(f"[-] Error writing Docker info: {e}"))


# ── IA applications ───────────────────────────────────────────────────────

# Répertoires identifiant directement une app (nom exact du dossier)
_IA_DIR_NAMES = {
    ".claude":   "Claude Code",
    ".aider":    "Aider",
    ".ollama":   "Ollama",
    ".lmstudio": "LM Studio",
    ".continue": "Continue.dev",
}

# Fichiers identifiant une app (nom exact, cherchés partout sur le FS)
_IA_FILE_NAMES = {
    ".aider.chat.history.md": "Aider",
    ".aider.input.history":   "Aider",
    "opencode.json":          "OpenCode",
}

# Répertoires identifiant une app uniquement quand leur parent est un dossier
# de données applicatives (AppData/Roaming, .config, Application Support, etc.)
_IA_APPDATA_NAMES = {
    "Cursor":      "Cursor",
    "ChatGPT":     "ChatGPT",
    "Perplexity":  "Perplexity",
    "Jan":         "Jan.ai",
    "LM Studio":   "LM Studio",
    "nomic.ai":    "GPT4All",
    "Continue":    "Continue.dev",
    "Antigravity": "Antigravity",
}

_APPDATA_PARENTS = {
    "Roaming", "Local", ".config",
    "Application Support", "ApplicationData",
}

# Répertoires à ignorer lors du walk (pseudo-FS, paquets, caches volumineux)
_FS_SKIP = {
    "proc", "sys", "dev", "run", "snap", "boot", "lost+found",
    "$Recycle.Bin", "System Volume Information",
    "node_modules", ".git", "__pycache__", ".npm", ".cargo",
    "site-packages", "dist-packages",
}


def _get_claude_account_email(home_dir):
    """
    Read ~/.claude.json — Claude Code's local account/state file, a sibling
    of the .claude/ directory (NOT inside it) — for the oauthAccount.emailAddress
    field, which identifies the account behind a `claude login` (OAuth /
    claude.ai subscription) session. Returns "" if the file/field is absent,
    which is expected when the machine instead uses API-key auth
    (ANTHROPIC_API_KEY / apiKeyHelper) — that path has no local account/email
    trace at all, only an org-scoped key.
    """
    claude_json_path = os.path.join(home_dir, ".claude.json")
    if not os.path.isfile(claude_json_path):
        return ""
    try:
        with open(claude_json_path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
        return data.get("oauthAccount", {}).get("emailAddress", "") or ""
    except Exception:
        return ""


def _get_aider_account(aider_dir):
    """
    Best-effort identification of the LLM provider account/API key tied to
    an Aider working directory. Aider has no "login" concept — it's driven
    entirely by API keys, so the closest equivalent to an "account" is the
    <provider>=<key> pair(s) it was configured with (openrouter, anthropic,
    openai, ...). Sources, in the same directory as the .aider.* files:
      - the CLI invocation banner recorded at the top of
        .aider.chat.history.md: "> ... --api-key <provider>=<key> ...";
      - .aider.conf.yml ("api-key: <provider>=<key>");
      - .env ("<PROVIDER>_API_KEY=<key>").
    Returns "<provider>=<key>[; <provider>=<key> ...]" or "" if none found.
    """
    found = {}  # provider -> key, first occurrence wins

    chat_path = os.path.join(aider_dir, ".aider.chat.history.md")
    if os.path.isfile(chat_path):
        try:
            with open(chat_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if not line.startswith(">"):
                        continue
                    for provider, key in re.findall(r'--api-key[= ]+([\w.-]+)=(\S+)', line):
                        found.setdefault(provider, key)
        except Exception:
            pass

    for cfg_name in (".aider.conf.yml", ".env"):
        cfg_path = os.path.join(aider_dir, cfg_name)
        if not os.path.isfile(cfg_path):
            continue
        try:
            with open(cfg_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            # .aider.conf.yml: "api-key: openrouter=sk-or-v1-xxx" (possibly quoted)
            for provider, key in re.findall(r'api-key:\s*["\']?([\w.-]+)=([^"\'\s]+)', content):
                found.setdefault(provider, key)
            # .env: "OPENROUTER_API_KEY=sk-or-v1-xxx", "ANTHROPIC_API_KEY=sk-ant-...", ...
            for var, key in re.findall(r'^([A-Z0-9_]+)_API_KEY=(\S+)$', content, re.MULTILINE):
                found.setdefault(var.lower().replace("_", "-"), key.strip('"\''))
        except Exception:
            pass

    if not found:
        return ""
    return "; ".join(f"{p}={k}" for p, k in found.items())


def get_gaming_platforms(mount_path, computer_name):
    print(yellow("[!] Searching for gaming platform artifacts (Steam, Origin/EA)..."))
    try:
        import importlib.util
        mod_path = os.path.join(os.path.dirname(__file__), "modules", "gaming_retrieve.py")
        if not os.path.isfile(mod_path):
            print(red("[-] modules/gaming_retrieve.py not found — skipping."))
            return
        spec   = importlib.util.spec_from_file_location("gaming_retrieve", mod_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        output_dir = os.path.join(script_path, result_folder)
        n_acc, n_fr = module.run(mount_path, computer_name, output_dir)
        if n_acc:
            print(green(f"[+] Gaming: {n_acc} account(s), {n_fr} friend(s) written to {output_dir}"))
        else:
            print(yellow("[!] Gaming: no accounts found."))
    except Exception as e:
        print(red(f"[-] Error in get_gaming_platforms: {e}"))


def get_ia_apps(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "ia_apps.csv")
    csv_columns  = ['computer_name', 'ia_app', 'ia_account', 'file_path']
    print(yellow("[!] Searching for AI assistant application artifacts (full FS scan)..."))

    try:
        counter               = 0
        reported              = set()
        claude_dirs           = []
        aider_dirs            = set()
        antigravity_brain_dirs = []
        copilot_vscode_dirs   = []

        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()

            def _write(app, path, account=""):
                nonlocal counter
                if path in reported:
                    return
                reported.add(path)
                writer.writerow({
                    "computer_name": computer_name,
                    "ia_app":        app,
                    "ia_account":    account,
                    "file_path":     path,
                })
                counter += 1

            for root, dirs, files in os.walk(mount_path, topdown=True, onerror=lambda e: None):
                # Élagage : on ne descend pas dans les répertoires à ignorer
                dirs[:] = [d for d in dirs if d not in _FS_SKIP]

                rel_root = os.path.relpath(root, mount_path)
                parent_name = os.path.basename(root)

                # ── Détection sur les sous-répertoires ───────────────────
                for d in list(dirs):
                    full_d = os.path.join(root, d)

                    # 1. Nom de dossier identifiant directement une app
                    if d in _IA_DIR_NAMES:
                        account = ""
                        if _IA_DIR_NAMES[d] == "Claude Code":
                            account = _get_claude_account_email(root)
                        _write(_IA_DIR_NAMES[d], full_d, account)
                        if _IA_DIR_NAMES[d] == "Claude Code":
                            claude_dirs.append(full_d)
                        dirs.remove(d)   # inutile de descendre plus loin
                        continue

                    # 2. github.copilot* dans un dossier extensions VS Code
                    if d.startswith("github.copilot") and parent_name == "extensions":
                        vscode_data_dir = os.path.dirname(root)
                        account = _get_copilot_account(vscode_data_dir)
                        _write("GitHub Copilot", full_d, account)
                        if vscode_data_dir not in copilot_vscode_dirs:
                            copilot_vscode_dirs.append(vscode_data_dir)
                        continue

                    # 3. Nom d'app sous un parent "appdata"
                    if d in _IA_APPDATA_NAMES and parent_name in _APPDATA_PARENTS:
                        app_name = _IA_APPDATA_NAMES[d]
                        account  = ""
                        if app_name == "Antigravity":
                            account = _get_antigravity_account(full_d)
                            # brain dir: home is 2 levels above AppData/Roaming
                            home_dir = os.path.dirname(os.path.dirname(root))
                            brain = os.path.join(home_dir, ".gemini", "antigravity", "brain")
                            if os.path.isdir(brain):
                                antigravity_brain_dirs.append(brain)
                        _write(app_name, full_d, account)
                        dirs.remove(d)
                        continue

                # ── Détection sur les fichiers ────────────────────────────
                for f in files:
                    if f in _IA_FILE_NAMES:
                        account = ""
                        if _IA_FILE_NAMES[f] == "Aider":
                            account = _get_aider_account(root)
                            aider_dirs.add(root)
                        elif _IA_FILE_NAMES[f] == "OpenCode":
                            account = _get_opencode_account(os.path.join(root, f))
                        _write(_IA_FILE_NAMES[f], os.path.join(root, f), account)

        if counter >= 1:
            print(green(f"[+] IA apps artifacts written into {output_file} ({counter} entries)"))
        else:
            print(yellow(f"No IA apps artifacts found, {output_file} should be empty"))

        # Prompt-capable IA tools detected -> collect their prompt/response
        # rows and write them all into one shared ia_prompts.csv (ia_app +
        # source_file distinguish which tool/file each row came from).
        prompt_rows = []
        if claude_dirs:
            prompt_rows.extend(get_claude_code_prompts(claude_dirs, computer_name))
        if antigravity_brain_dirs:
            prompt_rows.extend(get_antigravity_prompts(antigravity_brain_dirs, computer_name))
        if copilot_vscode_dirs:
            prompt_rows.extend(get_copilot_prompts(copilot_vscode_dirs, computer_name))
        if aider_dirs:
            prompt_rows.extend(get_aider_prompts(sorted(aider_dirs), computer_name))

        if prompt_rows:
            prompts_output_file = os.path.join(script_path, result_folder, "ia_prompts.csv")
            prompt_columns = ['computer_name', 'ia_app', 'ia_session', 'prompt', 'response', 'prompt_time', 'source_file']
            with open(prompts_output_file, mode='w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=prompt_columns)
                writer.writeheader()
                writer.writerows(prompt_rows)
            print(green(f"[+] IA prompts have been written into {prompts_output_file} ({len(prompt_rows)} entries)"))

    except Exception as e:
        print(red(f"[-] Error writing IA apps info: {e}"))


def _get_opencode_account(config_path):
    """OpenCode has no login on the Windows FS — API keys are in WSL global config."""
    return ""


def _get_copilot_account(vscode_data_dir):
    """
    Extract GitHub username from VS Code's GitHub auth sessions.
    Path: <vscode_data_dir>/User/globalStorage/vscode.github-authentication/sessions.json
    """
    sessions_path = os.path.join(vscode_data_dir, "User", "globalStorage",
                                  "vscode.github-authentication", "sessions.json")
    if not os.path.isfile(sessions_path):
        return ""
    try:
        with open(sessions_path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
        sessions = data if isinstance(data, list) else list(data.values()) if isinstance(data, dict) else []
        for s in sessions:
            if isinstance(s, dict):
                label = s.get("account", {}).get("label", "")
                if label:
                    return label
    except Exception:
        pass
    return ""


def _parse_copilot_chat_file(path):
    """
    Parse a Copilot Chat conversation JSON file.
    Handles VS Code's conversations.json and chatHistory.json formats.
    Returns [(prompt, response, timestamp), ...]
    """
    pairs = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)

        convs = []
        if isinstance(data, dict):
            convs = data.get("conversations", []) or data.get("chats", [])
        elif isinstance(data, list):
            convs = data

        for conv in convs:
            if not isinstance(conv, dict):
                continue
            session_ts = conv.get("creationDate", conv.get("lastMessageDate", ""))
            requests = conv.get("requests", conv.get("messages", []))
            for req in requests:
                if not isinstance(req, dict):
                    continue
                # prompt
                msg = req.get("message", req.get("prompt", req.get("text", "")))
                if isinstance(msg, dict):
                    prompt = msg.get("text", "") or " ".join(
                        p.get("value", "") for p in msg.get("parts", []) if isinstance(p, dict)
                    )
                else:
                    prompt = str(msg) if msg else ""
                # response
                resp = req.get("response", req.get("reply", []))
                if isinstance(resp, list):
                    response = " ".join(
                        r.get("value", "") for r in resp
                        if isinstance(r, dict) and not r.get("isCanceled")
                    )
                elif isinstance(resp, str):
                    response = resp
                else:
                    response = ""
                timestamp = req.get("timestamp", session_ts)
                if prompt.strip():
                    pairs.append((prompt.strip(), response.strip(), timestamp))
    except Exception:
        pass
    return pairs


def get_copilot_prompts(vscode_data_dirs, computer_name):
    """
    Walk VS Code User/workspaceStorage for Copilot Chat conversation files.
    Also checks globalStorage/github.copilot-chat/.
    Returns rows for ia_prompts.csv.
    """
    rows = []
    seen = set()

    _CHAT_CANDIDATES = [
        ("github.copilot.chat",  "conversations.json"),
        ("github.copilot-chat",  "conversations.json"),
        ("vscode.chat",          "chatHistory.json"),
    ]

    for vscode_data_dir in vscode_data_dirs:
        # workspaceStorage
        ws_root = os.path.join(vscode_data_dir, "User", "workspaceStorage")
        if os.path.isdir(ws_root):
            for ws_hash in os.listdir(ws_root):
                ws_dir = os.path.join(ws_root, ws_hash)
                if not os.path.isdir(ws_dir):
                    continue
                for sub, fname in _CHAT_CANDIDATES:
                    chat_path = os.path.join(ws_dir, sub, fname)
                    if not os.path.isfile(chat_path) or chat_path in seen:
                        continue
                    seen.add(chat_path)
                    for prompt, response, ts in _parse_copilot_chat_file(chat_path):
                        rows.append({
                            "computer_name": computer_name,
                            "ia_app":        "GitHub Copilot",
                            "ia_session":    ws_hash[:8],
                            "prompt":        prompt,
                            "response":      response,
                            "prompt_time":   ts,
                            "source_file":   chat_path,
                        })
        # globalStorage
        global_chat = os.path.join(vscode_data_dir, "User", "globalStorage", "github.copilot-chat")
        for fname in ("conversations.json", "chatHistory.json"):
            chat_path = os.path.join(global_chat, fname)
            if os.path.isfile(chat_path) and chat_path not in seen:
                seen.add(chat_path)
                for prompt, response, ts in _parse_copilot_chat_file(chat_path):
                    rows.append({
                        "computer_name": computer_name,
                        "ia_app":        "GitHub Copilot",
                        "ia_session":    "global",
                        "prompt":        prompt,
                        "response":      response,
                        "prompt_time":   ts,
                        "source_file":   chat_path,
                    })
    return rows


def _get_antigravity_account(appdata_path):
    """Read Antigravity account from AppData/Roaming/Antigravity/app_storage.json."""
    p = os.path.join(appdata_path, "app_storage.json")
    if not os.path.isfile(p):
        return ""
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
        return data.get("agy.onboarding.lastLoginUsername", "") or ""
    except Exception:
        return ""


def _parse_antigravity_transcript(path):
    """
    Parse one Antigravity transcript.jsonl into (prompt, response, timestamp) tuples.
    USER_EXPLICIT/USER_INPUT → prompt (between <USER_REQUEST> tags).
    MODEL/PLANNER_RESPONSE  → response (thinking field).
    Fallback for agentic sub-conversations: SYSTEM/SYSTEM_MESSAGE as prompt.
    """
    pairs = []
    pending_prompt = None
    pending_timestamp = None
    pending_response_parts = []

    def _flush():
        if pending_prompt is not None:
            pairs.append((
                pending_prompt,
                "\n".join(pending_response_parts).strip(),
                pending_timestamp or "",
            ))

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except Exception:
                    continue

                source    = event.get("source", "")
                etype     = event.get("type", "")
                content   = event.get("content", "") or ""
                timestamp = event.get("created_at", "")

                if source == "USER_EXPLICIT" and etype == "USER_INPUT":
                    m = re.search(r'<USER_REQUEST>(.*?)</USER_REQUEST>', content, re.DOTALL)
                    text = m.group(1).strip() if m else content[:500].strip()
                    if text:
                        _flush()
                        pending_prompt = text
                        pending_timestamp = timestamp
                        pending_response_parts = []

                elif source == "SYSTEM" and etype == "SYSTEM_MESSAGE" and pending_prompt is None:
                    # Agentic sub-conv: no USER_EXPLICIT, forwarded request in content
                    m = re.search(r'content=(.+?)(?:\n|$)', content)
                    text = (m.group(1).strip() if m else content[:300].strip())
                    if text:
                        _flush()
                        pending_prompt = text
                        pending_timestamp = timestamp
                        pending_response_parts = []

                elif source == "MODEL" and etype == "PLANNER_RESPONSE" and pending_prompt is not None:
                    thinking = event.get("thinking", "").strip()
                    if thinking:
                        pending_response_parts.append(thinking)

        _flush()
    except Exception:
        pass
    return pairs


def get_antigravity_prompts(brain_dirs, computer_name):
    """
    Sub-function of get_ia_apps(): parse Antigravity conversation transcripts.
    brain_dirs: list of ~/.gemini/antigravity/brain/ paths found during FS walk.
    Returns rows for ia_prompts.csv.
    """
    print(yellow("[!] Antigravity detected — parsing conversation history ..."))
    rows = []
    for brain_dir in brain_dirs:
        try:
            for conv_id in os.listdir(brain_dir):
                transcript = os.path.join(
                    brain_dir, conv_id,
                    ".system_generated", "logs", "transcript.jsonl",
                )
                if not os.path.isfile(transcript):
                    continue
                for prompt, response, timestamp in _parse_antigravity_transcript(transcript):
                    rows.append({
                        "computer_name": computer_name,
                        "ia_app":        "Antigravity",
                        "ia_session":    conv_id,
                        "prompt":        _escape_command_field(prompt),
                        "response":      _escape_command_field(response),
                        "prompt_time":   timestamp,
                        "source_file":   transcript,
                    })
        except Exception:
            pass
    return rows


def _parse_claude_transcript(path):
    """
    Parse one Claude Code session transcript
    (~/.claude/projects/<project-slug>/<session-uuid>.jsonl) into
    (prompt, response, timestamp) tuples.

    Each line is one event with a "type" ("user"/"assistant"/...) and a
    "message" (role + content). A "user" event only counts as a genuine
    prompt when its content is plain text — "user"-typed events whose
    content is a list of tool_result blocks are the model's own tool
    output being fed back, not something the human typed, so they're
    skipped. The paired response is the concatenation of every assistant
    text block that follows, across any number of tool-use/tool-result
    round trips, up to the next genuine user prompt (a single prompt can
    trigger several assistant turns before its final text answer).
    """
    pairs = []
    pending_prompt = None
    pending_timestamp = None
    pending_response_parts = []

    def _flush():
        if pending_prompt is not None:
            pairs.append((pending_prompt, "\n".join(pending_response_parts).strip(), pending_timestamp or ""))

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except Exception:
                    continue

                etype   = event.get("type")
                message = event.get("message", {}) or {}
                content = message.get("content")

                if etype == "user":
                    text = None
                    if isinstance(content, str):
                        text = content
                    elif isinstance(content, list) and content and all(
                        isinstance(b, dict) and b.get("type") == "text" for b in content
                    ):
                        text = "\n".join(b.get("text", "") for b in content)

                    if text is not None and text.strip():
                        _flush()
                        pending_prompt = text.strip()
                        pending_timestamp = event.get("timestamp", "")
                        pending_response_parts = []
                    # else: tool_result feedback disguised as a "user" event — not a real prompt, ignore

                elif etype == "assistant" and pending_prompt is not None:
                    if isinstance(content, list):
                        for block in content:
                            if isinstance(block, dict) and block.get("type") == "text":
                                t = block.get("text", "").strip()
                                if t:
                                    pending_response_parts.append(t)
                    elif isinstance(content, str) and content.strip():
                        pending_response_parts.append(content.strip())

        _flush()
    except Exception as e:
        print(red(f"[-] Error reading transcript {path}: {e}"))
    return pairs


def _parse_claude_history_jsonl(path):
    """
    ~/.claude/history.jsonl backs Claude Code's shell-style prompt recall
    (up-arrow) — each line is {"display": <prompt text>, "timestamp":
    <epoch ms>, "project": <cwd>, "sessionId": <uuid>}. No response is
    stored here; only used as a fallback to catch prompts with no matching
    session transcript (e.g. a crashed session, or a projects/ subfolder
    that got deleted).
    Returns a list of (prompt, timestamp, session_id) tuples.
    """
    prompts = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except Exception:
                    continue

                display = (entry.get("display") or "").strip()
                if not display:
                    continue

                timestamp = ""
                ts_ms = entry.get("timestamp")
                if ts_ms:
                    try:
                        timestamp = datetime.fromtimestamp(int(ts_ms) / 1000).strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        timestamp = ""

                session_id = (entry.get("sessionId") or "").strip()
                prompts.append((display, timestamp, session_id))
    except Exception as e:
        print(red(f"[-] Error reading {path}: {e}"))
    return prompts


def get_claude_code_prompts(claude_dirs, computer_name):
    """
    Sub-function of get_ia_apps(): only called when it has actually found
    one or more .claude directories. For each, extract prompt/response
    pairs:
      - primary source: ~/.claude/projects/**/*.jsonl session transcripts,
        which hold real prompts paired with the assistant's answer;
      - secondary/fallback source: ~/.claude/history.jsonl (prompt +
        timestamp only, no response) — only added for prompts not already
        recovered from a transcript, to catch orphaned entries.

    Prompt/response text is escaped with _escape_command_field() (embedded
    newlines -> literal \\n) so a multi-line prompt or a code block in a
    response can never break a line-oriented CSV consumer — same issue as
    the zsh multi-line command history fix.

    claude_dirs: list of .claude directory paths already located by get_ia_apps().
    Returns a list of row dicts (computer_name, ia_app, prompt, response,
    timestamp, source_file) — get_ia_apps() is responsible for writing them
    to the shared ia_prompts.csv alongside other IA tools' rows.
    """
    print(yellow("[!] Claude Code detected — parsing prompt history ..."))

    rows = []
    seen_prompts = set()

    for claude_dir in claude_dirs:
        # 1. Session transcripts (real prompt/response pairs)
        projects_dir = os.path.join(claude_dir, "projects")
        if os.path.isdir(projects_dir):
            for project_name in os.listdir(projects_dir):
                project_path = os.path.join(projects_dir, project_name)
                if not os.path.isdir(project_path):
                    continue
                for fname in os.listdir(project_path):
                    if not fname.endswith(".jsonl"):
                        continue
                    transcript_path = os.path.join(project_path, fname)
                    session_id = fname[:-6]  # strip .jsonl → session UUID
                    for prompt, response, timestamp in _parse_claude_transcript(transcript_path):
                        seen_prompts.add(prompt)
                        rows.append({
                            "computer_name": computer_name,
                            "ia_app": "Claude Code",
                            "ia_session": session_id,
                            "prompt": _escape_command_field(prompt),
                            "response": _escape_command_field(response),
                            "prompt_time": timestamp,
                            "source_file": transcript_path,
                        })

        # 2. history.jsonl (fallback for prompts with no matching transcript)
        history_path = os.path.join(claude_dir, "history.jsonl")
        if os.path.isfile(history_path):
            for prompt, timestamp, session_id in _parse_claude_history_jsonl(history_path):
                if prompt in seen_prompts:
                    continue
                seen_prompts.add(prompt)
                rows.append({
                    "computer_name": computer_name,
                    "ia_app": "Claude Code",
                    "ia_session": session_id,
                    "prompt": _escape_command_field(prompt),
                    "response": "",
                    "prompt_time": timestamp,
                    "source_file": history_path,
                })

    return rows


def _parse_aider_input_history(path):
    """
    .aider.input.history is a prompt_toolkit FileHistory file: each entry is
    "# <timestamp>" followed by the (possibly multi-line) prompt, one line
    per source line prefixed with "+", e.g.:

        # 2025-06-14 02:56:47.239474
        +first line of the prompt
        +second line of the prompt

    Returns a list of (prompt, timestamp) tuples.
    """
    entries = []
    pending_lines = []
    pending_ts = None

    def _flush():
        if pending_ts is not None:
            prompt = "\n".join(pending_lines).strip()
            if prompt:
                entries.append((prompt, pending_ts))

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.rstrip("\n")
                m = re.match(r'^#\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*$', line)
                if m:
                    _flush()
                    pending_ts = m.group(1)
                    pending_lines = []
                    continue
                if line.startswith("+"):
                    pending_lines.append(line[1:])
        _flush()
    except Exception as e:
        print(red(f"[-] Error reading {path}: {e}"))
    return entries


def _parse_aider_chat_history(path):
    """
    .aider.chat.history.md is Aider's markdown conversation transcript:
      - "# aider chat started at <timestamp>" marks a new session (one
        timestamp per session, not per message);
      - each "#### " -prefixed line is (one line of) a user prompt;
      - each "> " -prefixed line is Aider's own tool/meta noise (banners,
        git commit messages, "Tokens: ... Cost: ..." lines) — not
        conversation content, discarded;
      - everything else is the assistant's raw markdown reply.

    Returns a list of (prompt, response, session_timestamp) tuples.
    """
    pairs = []
    session_ts = ""
    prompt_lines = []
    response_lines = []
    have_prompt = False
    in_prompt_block = False   # True while still consuming consecutive "####" lines of the CURRENT prompt

    def _flush():
        if have_prompt:
            prompt = "\n".join(prompt_lines).strip()
            response = "\n".join(response_lines).strip()
            if prompt:
                pairs.append((prompt, response, session_ts))

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.rstrip("\n").rstrip()  # also drops the markdown trailing-double-space line break

                m_session = re.match(r'^#\s+aider chat started at\s+(.+)$', line)
                if m_session:
                    _flush()
                    session_ts = m_session.group(1).strip()
                    prompt_lines, response_lines, have_prompt, in_prompt_block = [], [], False, False
                    continue

                if line.startswith("####"):
                    content = line[4:]
                    if content.startswith(" "):
                        content = content[1:]
                    if have_prompt and not in_prompt_block:
                        # already past this turn's prompt block (into its response) -> new prompt
                        _flush()
                        prompt_lines, response_lines = [], []
                    prompt_lines.append(content)
                    have_prompt = True
                    in_prompt_block = True
                    continue

                if line.startswith(">"):
                    in_prompt_block = False
                    continue

                if have_prompt:
                    response_lines.append(line)
                    in_prompt_block = False

        _flush()
    except Exception as e:
        print(red(f"[-] Error reading {path}: {e}"))
    return pairs


def get_aider_prompts(aider_dirs, computer_name):
    """
    Sub-function of get_ia_apps(): only called when it has found one or more
    directories containing Aider's .aider.chat.history.md / .aider.input.history.
    For each directory, extract prompt/response pairs:
      - primary source: .aider.chat.history.md, which holds the full
        conversation (prompt + the assistant's reply) but only one
        timestamp per session, not per message;
      - .aider.input.history gives a precise per-prompt timestamp (down to
        the microsecond, no response) — used to sharpen the timestamp of a
        matching chat-history prompt (exact text match), and as a fallback
        source (response left empty) for prompts with no match at all in
        chat.history.md.

    Prompt/response text is escaped with _escape_command_field() for the
    same reason as the zsh/Claude Code history: a multi-line prompt or a
    diff in a response must never break a line-oriented CSV consumer.

    aider_dirs: list of directories already located by get_ia_apps().
    Returns a list of row dicts (computer_name, ia_app, prompt, response,
    timestamp, source_file) — get_ia_apps() is responsible for writing them
    to the shared ia_prompts.csv alongside other IA tools' rows.
    """
    print(yellow("[!] Aider detected — parsing prompt history ..."))

    rows = []

    for aider_dir in aider_dirs:
        chat_path  = os.path.join(aider_dir, ".aider.chat.history.md")
        input_path = os.path.join(aider_dir, ".aider.input.history")

        input_entries = _parse_aider_input_history(input_path) if os.path.isfile(input_path) else []
        ts_by_prompt = {}
        for prompt, ts in input_entries:
            ts_by_prompt.setdefault(prompt, ts)   # first occurrence wins if typed more than once

        seen_prompts = set()

        if os.path.isfile(chat_path):
            for prompt, response, session_ts in _parse_aider_chat_history(chat_path):
                seen_prompts.add(prompt)
                timestamp = ts_by_prompt.get(prompt, session_ts)
                rows.append({
                    "computer_name": computer_name,
                    "ia_app": "Aider",
                    "ia_session": "",
                    "prompt": _escape_command_field(prompt),
                    "response": _escape_command_field(response),
                    "prompt_time": timestamp,
                    "source_file": chat_path,
                })

        # fallback: prompts typed but with no match in chat history (e.g. a truncated/corrupted .md)
        for prompt, ts in input_entries:
            if prompt in seen_prompts:
                continue
            seen_prompts.add(prompt)
            rows.append({
                "computer_name": computer_name,
                "ia_app": "Aider",
                "ia_session": "",
                "prompt": _escape_command_field(prompt),
                "response": "",
                "prompt_time": ts,
                "source_file": input_path,
            })

    return rows


def _mount_vhdx(vhdx_path):
    """Copy vhdx_path to /tmp (sparse), connect via qemu-nbd, mount read-only.
    Returns (mount_point, nbd_dev, tmp_vhdx) on success, (None, None, None) on failure."""
    try:
        r = subprocess.run(["qemu-nbd", "--version"], capture_output=True)
        if r.returncode != 0:
            print(yellow(f"[!] qemu-nbd not available, skipping VHDX mount: {vhdx_path}"))
            return None, None, None
    except Exception:
        print(yellow(f"[!] qemu-nbd not found (install qemu-utils), skipping: {vhdx_path}"))
        return None, None, None
    base        = os.path.basename(vhdx_path)
    tmp_vhdx    = f"/tmp/mat_vhdx_{os.getpid()}_{base}"
    mount_point = f"/tmp/mat_mnt_{os.getpid()}_{base}"
    nbd_dev     = None
    try:
        print(yellow(f"[!] Copying {base} to /tmp (sparse)..."))
        r_cp = subprocess.run(
            ["cp", "--sparse=always", vhdx_path, tmp_vhdx],
            capture_output=True, timeout=600
        )
        if r_cp.returncode != 0:
            print(red(f"[-] Copy failed: {r_cp.stderr.decode(errors='replace').strip()}"))
            return None, None, None
        subprocess.run(["modprobe", "nbd", "max_part=8"], capture_output=True)
        time.sleep(0.5)
        os.makedirs(mount_point, exist_ok=True)
        for i in range(16):
            candidate = f"/dev/nbd{i}"
            if not os.path.exists(candidate):
                continue
            r = subprocess.run(
                ["qemu-nbd", f"--connect={candidate}", tmp_vhdx],
                capture_output=True, timeout=30
            )
            if r.returncode == 0:
                nbd_dev = candidate
                break
        if nbd_dev is None:
            print(red(f"[-] Could not connect {base} to any /dev/nbd device"))
            os.remove(tmp_vhdx)
            os.rmdir(mount_point)
            return None, None, None
        print(yellow(f"[!] Mounting {base} via {nbd_dev}..."))
        time.sleep(1)
        for dev in (nbd_dev, f"{nbd_dev}p1"):
            r2 = subprocess.run(
                ["mount", "-o", "ro", dev, mount_point],
                capture_output=True, timeout=15
            )
            if r2.returncode == 0:
                print(green(f"[+] {base} mounted at {mount_point}"))
                return mount_point, nbd_dev, tmp_vhdx
        print(red(f"[-] mount failed for {base}: {r2.stderr.decode(errors='replace').strip()}"))
        subprocess.run(["qemu-nbd", "--disconnect", nbd_dev], capture_output=True, timeout=15)
        os.remove(tmp_vhdx)
        try:
            os.rmdir(mount_point)
        except Exception:
            pass
        return None, None, None
    except Exception as e:
        print(red(f"[-] Error mounting VHDX {vhdx_path}: {e}"))
        try:
            if nbd_dev:
                subprocess.run(["qemu-nbd", "--disconnect", nbd_dev], capture_output=True, timeout=15)
            if os.path.exists(tmp_vhdx):
                os.remove(tmp_vhdx)
            if os.path.isdir(mount_point):
                os.rmdir(mount_point)
        except Exception:
            pass
        return None, None, None


def _umount_vhdx(mount_point, nbd_dev, tmp_vhdx=None):
    try:
        subprocess.run(["umount", mount_point], capture_output=True, timeout=15)
    except Exception:
        pass
    try:
        subprocess.run(["qemu-nbd", "--disconnect", nbd_dev], capture_output=True, timeout=15)
    except Exception:
        pass
    try:
        os.rmdir(mount_point)
    except Exception:
        pass
    if tmp_vhdx:
        try:
            os.remove(tmp_vhdx)
        except Exception:
            pass



def get_windows_docker(mount_path, computer_name):
    """
    Detect Docker containers on a Windows image regardless of which
    application is running them: native Windows Docker Engine
    (ProgramData\\Docker\\containers), Docker Desktop's WSL2 data disk
    (AppData\\Local\\Docker\\...\\docker_data.vhdx / ext4.vhdx), or a plain
    WSL distro that happens to have Docker installed inside it
    (AppData\\Local\\Packages\\<distro>\\LocalState\\*.vhdx).

    Container rows use the exact same schema as get_linux_docker(), plus a
    'container_app' column identifying which of the above hosted it — so
    downstream analysis doesn't need to care which application was used.

    Artifact-only findings (a .vhdx that couldn't be mounted, Docker Desktop
    / Docker CLI config files) have no container to attach to and are
    written separately to windows_docker_artifacts.csv.
    """
    output_file = os.path.join(script_path, result_folder, "windows_docker.csv")
    artifacts_output_file = os.path.join(script_path, result_folder, "windows_docker_artifacts.csv")
    csv_columns = [
        'computer_name', 'container_name', 'container_state', 'container_ip',
        'exposed_ports', 'volumes', 'container_logs', 'overlay_directory',
        'image_url', 'build_time', 'container_app',
    ]
    artifact_columns = ['computer_name', 'type', 'artifact_path']
    print(yellow("[!] Retrieving Docker container information (native / Docker Desktop / WSL)..."))

    container_rows = []
    artifact_rows = []

    def _add_container(row, container_app):
        row['container_app'] = container_app
        container_rows.append(row)

    def _add_artifact(type_, artifact_path):
        artifact_rows.append({
            "computer_name": computer_name,
            "type": type_,
            "artifact_path": artifact_path,
        })

    try:
        # ── 1. Native Windows Docker containers (ProgramData\Docker\containers\) ──
        win_containers_dir = os.path.join(mount_path, "ProgramData", "Docker", "containers")
        win_buildkit_db    = os.path.join(mount_path, "ProgramData", "Docker", "buildkit", "metadata_v2.db")

        win_metadata = {}
        try:
            if os.path.exists(win_buildkit_db):
                print(f" Docker native mode found.")
                with open(win_buildkit_db, "rb") as f:
                    raw = f.read()
                content  = raw.decode("latin-1")
                desc_re  = re.compile(r'cache\.description\{"value":"pulled from ([^"]+)"\}')
                diff_re  = re.compile(r'cache\.diffID\{"value":"(sha256:[a-f0-9]{64})"\}')
                ts_re    = re.compile(r'cache\.createdAt\{"value":(\d+)\}')
                WINDOW   = 3000
                for m in desc_re.finditer(content):
                    try:
                        url     = m.group(1)
                        pos     = m.start()
                        segment = content[max(0, pos - WINDOW) : pos + WINDOW]
                        diff_m  = diff_re.search(segment)
                        if not diff_m:
                            continue
                        diff_id   = diff_m.group(1)
                        pull_time = ""
                        ts_m = ts_re.search(segment)
                        if ts_m:
                            try:
                                ns = int(ts_m.group(1))
                                pull_time = (
                                    datetime(1970, 1, 1) + timedelta(seconds=ns / 1e9)
                                ).strftime("%Y-%m-%dT%H:%M:%SZ")
                            except Exception:
                                pass
                        win_metadata[diff_id] = {"url": url, "pull_time": pull_time}
                    except Exception:
                        continue
        except Exception:
            pass

        if os.path.isdir(win_containers_dir):
            try:
                for container_id in os.listdir(win_containers_dir):
                    container_path = os.path.join(win_containers_dir, container_id)
                    config_path    = os.path.join(container_path, "config.v2.json")
                    if not os.path.isfile(config_path):
                        continue
                    try:
                        with open(config_path, 'r', encoding='utf-8') as f:
                            data = json.load(f)
                        container_name  = data.get("Name", "").lstrip("/")
                        container_state = data.get("State", {}).get("Running", "")
                        container_ip    = ""
                        networks = data.get("NetworkSettings", {}).get("Networks", {})
                        for net_data in networks.values():
                            ip = net_data.get("IPAddress")
                            if ip:
                                container_ip = ip
                                break
                        container_ports = ",".join(
                            data.get("Config", {}).get("ExposedPorts", {}).keys()
                        ) if data.get("Config", {}).get("ExposedPorts") else ""
                        container_logs = data.get("LogPath", "") or ""
                        if container_logs:
                            container_logs = os.path.join(
                                mount_path, container_logs.lstrip("/\\")
                            )
                        mounts  = data.get("MountPoints", {})
                        volumes = ",".join(
                            [m.get("Source", "") for m in mounts.values() if "Source" in m]
                        )
                        graphdriver       = data.get("GraphDriver", {})
                        graph_data        = graphdriver.get("Data", {})
                        overlay_directory = graph_data.get("Dir") or graph_data.get("MergedDir") or "Unknown"
                        image_url  = ""
                        build_time = ""
                        image_field = data.get("Image", "")
                        if image_field and ":" in image_field:
                            try:
                                algo, digest = image_field.split(":", 1)
                                for driver in ("windowsfilter", "overlay2"):
                                    imagedb_path = os.path.join(
                                        mount_path, "ProgramData", "Docker", "image",
                                        driver, "imagedb", "content", algo, digest
                                    )
                                    if os.path.exists(imagedb_path):
                                        with open(imagedb_path, "r", encoding="utf-8") as f:
                                            img_data = json.load(f)
                                        build_time = img_data.get("created", "")
                                        for diff_id in img_data.get("rootfs", {}).get("diff_ids", []):
                                            if diff_id in win_metadata:
                                                image_url = win_metadata[diff_id]["url"]
                                                break
                                        break
                            except Exception:
                                pass
                        _add_container({
                            "computer_name":     computer_name,
                            "container_name":    container_name,
                            "container_state":   container_state,
                            "container_ip":      container_ip,
                            "exposed_ports":     container_ports,
                            "volumes":           volumes,
                            "container_logs":    container_logs,
                            "overlay_directory": overlay_directory,
                            "image_url":         image_url,
                            "build_time":        build_time,
                        }, container_app="docker_native")
                    except Exception as e:
                        print(red(f"[-] Error processing Windows container {container_id}: {e}"))
            except Exception:
                pass

        # ── 2. Docker Desktop WSL2 + WSL distros (per user) ─────────────────────
        users_dir = os.path.join(mount_path, "Users")
        if os.path.isdir(users_dir):
            print(f" Docker WSL mode found.")
            try:
                for username in os.listdir(users_dir):
                    user_path = os.path.join(users_dir, username)
                    if not os.path.isdir(user_path):
                        continue

                    # AppData\Local\Docker\ — Docker Desktop WSL2 disks (ext4.vhdx / docker_data.vhdx)
                    docker_local = os.path.join(user_path, "AppData", "Local", "Docker")
                    if os.path.isdir(docker_local):
                        try:
                            for subroot, _, subfiles in os.walk(docker_local, onerror=lambda e: None):
                                for fname in subfiles:
                                    if fname.lower().endswith(".vhdx"):
                                        vhdx = os.path.join(subroot, fname)
                                        vhdx_mount, nbd_dev, tmp_vhdx = _mount_vhdx(vhdx)
                                        found_container = False
                                        if vhdx_mount:
                                            try:
                                                for row in _collect_docker_containers(vhdx_mount, computer_name):
                                                    _add_container(row, container_app="docker_desktop_wsl2")
                                                    found_container = True
                                            finally:
                                                _umount_vhdx(vhdx_mount, nbd_dev, tmp_vhdx)
                                        if not found_container:
                                            # engine disk (ext4.vhdx) or unmountable/empty data disk:
                                            # keep the artifact as evidence Docker Desktop was installed
                                            _add_artifact("docker_desktop_wsl_disk", vhdx)
                        except Exception:
                            pass

                    # AppData\Roaming\Docker\ — Docker Desktop settings / daemon config
                    docker_roaming = os.path.join(user_path, "AppData", "Roaming", "Docker")
                    if os.path.isdir(docker_roaming):
                        try:
                            for cfg_file in ("settings.json", "settings-store.json", "daemon.json"):
                                cfg_path = os.path.join(docker_roaming, cfg_file)
                                if os.path.isfile(cfg_path):
                                    _add_artifact("docker_desktop_config", cfg_path)
                        except Exception:
                            pass

                    # .docker\config.json — Docker CLI credentials / config
                    docker_cli = os.path.join(user_path, ".docker", "config.json")
                    if os.path.isfile(docker_cli):
                        try:
                            _add_artifact("docker_cli_config", docker_cli)
                        except Exception:
                            pass

                    # AppData\Local\Packages\<distro>\LocalState\*.vhdx — plain WSL distro disks
                    packages_dir = os.path.join(user_path, "AppData", "Local", "Packages")
                    if os.path.isdir(packages_dir):
                        try:
                            for pkg_name in os.listdir(packages_dir):
                                local_state = os.path.join(packages_dir, pkg_name, "LocalState")
                                if not os.path.isdir(local_state):
                                    continue
                                try:
                                    for fname in os.listdir(local_state):
                                        if fname.lower().endswith(".vhdx"):
                                            vhdx = os.path.join(local_state, fname)
                                            print(yellow(f"[!] WSL distro disk found: {pkg_name} → {vhdx}"))
                                            if automate:
                                                do_mount = 'y'
                                            else:
                                                do_mount = input("    Mount and analyze? (y/N) ").strip().lower()
                                            if do_mount != 'y':
                                                _add_artifact("wsl_distro_disk", vhdx)
                                                continue
                                            vhdx_mount, nbd_dev, tmp_vhdx = _mount_vhdx(vhdx)
                                            found_container = False
                                            if vhdx_mount:
                                                try:
                                                    for row in _collect_docker_containers(vhdx_mount, computer_name):
                                                        _add_container(row, container_app=f"wsl:{pkg_name}")
                                                        found_container = True
                                                finally:
                                                    _umount_vhdx(vhdx_mount, nbd_dev, tmp_vhdx)
                                            if not found_container:
                                                _add_artifact("wsl_distro_disk", vhdx)
                                except Exception:
                                    pass
                        except Exception:
                            pass

                    # AppData\Local\wsl\{GUID}\*.vhdx — nouveau format WSL (Windows 11 / wsl --install)
                    wsl_new = os.path.join(user_path, "AppData", "Local", "wsl")
                    if os.path.isdir(wsl_new):
                        try:
                            for guid_name in os.listdir(wsl_new):
                                guid_dir = os.path.join(wsl_new, guid_name)
                                if not os.path.isdir(guid_dir):
                                    continue
                                try:
                                    for fname in os.listdir(guid_dir):
                                        if fname.lower().endswith(".vhdx"):
                                            vhdx = os.path.join(guid_dir, fname)
                                            print(yellow(f"[!] WSL distro disk found: {guid_name} → {vhdx}"))
                                            if automate:
                                                do_mount = 'y'
                                            else:
                                                do_mount = input("    Mount and analyze? (y/N) ").strip().lower()
                                            if do_mount != 'y':
                                                _add_artifact("wsl_distro_disk", vhdx)
                                                continue
                                            vhdx_mount, nbd_dev, tmp_vhdx = _mount_vhdx(vhdx)
                                            found_container = False
                                            if vhdx_mount:
                                                try:
                                                    for row in _collect_docker_containers(vhdx_mount, computer_name):
                                                        _add_container(row, container_app=f"wsl_new:{guid_name}")
                                                        found_container = True
                                                finally:
                                                    _umount_vhdx(vhdx_mount, nbd_dev, tmp_vhdx)
                                            if not found_container:
                                                _add_artifact("wsl_distro_disk", vhdx)
                                except Exception:
                                    pass
                        except Exception:
                            pass
            except Exception:
                pass

        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(container_rows)

        with open(artifacts_output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=artifact_columns)
            writer.writeheader()
            writer.writerows(artifact_rows)

        if container_rows:
            print(green(f"[+] Docker container data has been written into {output_file} ({len(container_rows)} entries)"))
        else:
            print(yellow(f"No Docker container data found, {output_file} should be empty"))

        if artifact_rows:
            print(green(f"[+] Docker artifacts (configs / unmounted disks) written into {artifacts_output_file} ({len(artifact_rows)} entries)"))

    except Exception as e:
        print(red(f"[-] Error writing Docker info: {e}"))


def get_windows_machine_name(mount_path):
    #chaine = "Informations du système Windows"
    #print (bandeau(chaine))
    if automate:
        user_input = 'n'
    else:
        user_input = input("Do you want to set computer name ? (y/N) ").strip().lower()
    if user_input == 'y':
        if automate:
            computer_name = ''
        else:
            computer_name = input("Veuillez entrer le nom de la machine: ").strip()
        return computer_name
    else:
        path_to_reg_hive = (mount_path+ 'Windows/System32/config/SYSTEM')
        try:
            reg = Registry.Registry(path_to_reg_hive)
            key = reg.open("ControlSet001\\Control\\ComputerName\\ComputerName")
            for value in [v for v in key.values()
                           if v.value_type() == Registry.RegSZ or
                              v.value_type() == Registry.RegExpandSZ]:
                if value.name() == "ComputerName":
                    return value.value()
        except Registry.RegistryKeyNotFoundException:
            print(yellow("[!] ComputerName registry key not found — using 'Unknown'."))
        except Exception as e:
            print(yellow(f"[!] Could not read SYSTEM hive for ComputerName ({e}) — using 'Unknown'."))
        return "Unknown"

def get_windows_mounted_devices(mount_path):
    path_to_reg_hive = mount_path + 'Windows/System32/config/SYSTEM'
    try:
        reg = Registry.Registry(path_to_reg_hive)
        key = reg.open("MountedDevices")
    except Registry.RegistryKeyNotFoundException:
        print(yellow("[!] MountedDevices key not found — skipping."))
        return
    except Exception as e:
        print(yellow(f"[!] Could not read SYSTEM hive for mounted devices ({e}) — skipping."))
        return

    for value in key.values():
        print(f"{value.name()}")


def get_windows_disk_volumes(mount_path):
    chaine = "Volumes de disque"
    print(bandeau(chaine))
    path_to_reg_hive = mount_path + 'Windows/System32/config/SYSTEM'
    try:
        reg = Registry.Registry(path_to_reg_hive)
    except Exception as e:
        print(yellow(f"[!] Could not read SYSTEM hive for disk volumes ({e}) — skipping."))
        return

    possible_disk_enum_path = [
        "CurrentControlSet\\Services\\Disk\\Enum",
        "ControlSet001\\Services\\Disk\\Enum",
        "CurrentControlSet\\MountedDevices",
        "ControlSet001\\MountedDevices",
        "CurrentControlSet\\Enum\\STORAGE\\Volume",
        "ControlSet001\\Enum\\STORAGE\\Volume"
    ]


    # Flag to check if any information is found
    found_any = False

    # Iterate over the possible paths
    for path in possible_disk_enum_path:
        try:
            key = reg.open(path)
            print(f"\nFound disk information in: {path}")
            found_any = True

            # Check if the key has subkeys (as in STORAGE\Volume or Disk\Enum)
            if len(key.subkeys()) > 0:
                for subkey in key.subkeys():
                    print(f"Subkey: {subkey.name()}")
                    for value in subkey.values():
                        print(f"{value.name()}: {value.value()}")
                    print("-" * 40)
            else:
                # If no subkeys, print values directly
                for value in key.values():
                    print(f"{value.name()}: {value.value()}")
                print("-" * 40)

        except Registry.RegistryKeyNotFoundException:
            print(f"Couldn't find the key at {path}. Continuing...")

    if not found_any:
        print("No disk information found in any path.")


def decode_product_key(digital_product_id):
    key_offset = 52  # Position du début de la clé dans DigitalProductId
    chars = "BCDFGHJKMPQRTVWXY2346789"  # Alphabet de 24 caractères
    key = []
    
    for i in range(25):
        current = 0
        for j in range(14, -1, -1):
            current = current * 256 + digital_product_id[key_offset + j]
            digital_product_id[key_offset + j] = current // 24
            current = current % 24
        key.insert(0, chars[current])
    
    for i in range(4, 25, 5):
        key.insert(i, "-")

    return "".join(key)

def get_windows_info(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "windows_system_info.csv"  # Assurez-vous que result_folder est défini si nécessaire
    csv_columns = ['computer_name', 'windows_version', 'build_version', 'installation_date', 'ntp_server', 'last_update', 'last_event', 'keyboard_layout', 'license_key', 'proxy_server', 'proxy_enabled', 'timezone']

    # Initialisation des variables
    system_info = {
        'computer_name': computer_name,
        'windows_version': '',
        'build_version': '',
        'installation_date': '',
        'ntp_server': '',
        'last_update': '',
        'last_event': '',
        'keyboard_layout': '',
        'license_key': '',
        'proxy_server': '',
        'proxy_enabled': '',
        'timezone': ''
    }
    print(yellow(f"[!] Retrieving system information..."))
    # Récupération des informations NTP (dans le registre SYSTEM)
    path_to_reg_hive = os.path.join(mount_path, 'Windows/System32/config/SYSTEM')
    try:
        reg = Registry.Registry(path_to_reg_hive)
        ntp_key = reg.open("ControlSet001\\Services\\W32Time\\Parameters")
        ## rajouter la timezone
        for value in ntp_key.values():
            if value.name() == "NtpServer":
                system_info['ntp_server'] = value.value()
    except Exception as e:
        print(red(f"Erreur lors de la récupération des informations NTP: {e}"))
    try:
        reg = Registry.Registry(path_to_reg_hive)
        possible_timezone_key_paths = [
            "ControlSet001\\Control\\TimeZoneInformation",
            "ROOT\\ControlSet001\\Control\\TimeZoneInformation",
        ]
    
        for path in possible_timezone_key_paths:
            try:
                key = reg.open(path)
                for value in key.values():
                    if value.name() == "TimeZoneKeyName":
                        system_info["timezone"] = value.value()
            except Registry.RegistryKeyNotFoundException:
                continue
    
    except Exception as e:
        print(red(f"[-] Error retrieving timezone configuration: {e}"))



    try:
        path_to_ntdat = os.path.join(mount_path, 'Users/Default/NTUSER.DAT')
        reg = Registry.Registry(path_to_ntdat)
        keyboard_key = reg.open("Keyboard Layout\\Preload")
        for value in keyboard_key.values():
            layout_hex = value.value()
            layout_int = int(layout_hex, 16)
            lang_code = locale.windows_locale.get(layout_int)
            if lang_code:
                system_info['keyboard_layout'] = lang_code
            else:
                lang_code = ""
                system_info['keyboard_layout'] = lang_code
    except Exception as e:
        print(red(f"[-] Error retrieving keyboard layout : {e}"))



    # Récupération des informations de produit et d'installation (dans le registre SOFTWARE)
    path_to_reg_hive = os.path.join(mount_path, 'Windows/System32/config/SOFTWARE')
    try:
        reg = Registry.Registry(path_to_reg_hive)
        key = reg.open("Microsoft\\Windows NT\\CurrentVersion")

        # Récupérer la version de Windows et le build
        build_number, ubr = '', ''
        for value in key.values():
            if value.name() == "ProductName":
                system_info['windows_version'] = value.value()
            elif value.name() == "CurrentBuildNumber":
                build_number = str(value.value())
            elif value.name() == "UBR":
                ubr = str(value.value())
        if build_number:
            system_info['build_version'] = f"{build_number}.{ubr}" if ubr else build_number

        # Récupérer la date d'installation
        for value in key.values():
            if value.name() == "InstallDate":
                install_date_timestamp = value.value()
                date_time = datetime.fromtimestamp(install_date_timestamp)
                system_info['installation_date'] = date_time.strftime("%Y-%m-%d %H:%M:%S")
            elif value.name() == "DigitalProductId":
                digital_product_id = value.value()
                #print(digital_product_id)
                if len(digital_product_id) == 15:  # Windows 7 et antérieurs
                    deciphered_digital_product_id = digital_product_id.decode(errors='ignore')  # En clair
                    #print(deciphered_digital_product_id)
                    system_info['license_key'] = deciphered_digital_product_id
                else:  # Windows 8+
                    deciphered_digital_product_id = decode_product_key(bytearray(digital_product_id))
                    #print(deciphered_digital_product_id)
                    system_info['license_key'] = deciphered_digital_product_id
    except Exception as e:
        print(red(f"[-]Error retrieving system installation information: {e}"))

    # Récupération du serveur Proxy si paramétré (dans le registre SOFTWARE)
    path_to_reg_hive = os.path.join(mount_path, 'Windows/System32/config/SOFTWARE')
    try:
        reg = Registry.Registry(os.path.join(mount_path, 'Windows/System32/config/SOFTWARE'))
    
        possible_proxy_key_paths = [
            "Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            "Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections"
        ]
    
        for path in possible_proxy_key_paths:
            try:
                key = reg.open(path)
                for value in key.values():
                    if value.name() == "ProxyServer":
                        system_info["proxy_server"] = value.value()
                        print(f"{proxy_server}")
                    if value.name() == "ProxyEnable":
                        system_info["proxy_enabled"] = value.value()
            except Registry.RegistryKeyNotFoundException:
                continue
    
    except Exception as e:
        print(red(f"[-] Error retrieving proxy configuration: {e}"))




    # Récupération du dernier événement (last_event)
    try:
        last_event_log = os.path.join(mount_path, 'Windows/System32/winevt/Logs/System.evtx')
        if os.path.exists(last_event_log):
            last_log_infos = os.stat(last_event_log)
            timestamp = last_log_infos.st_mtime
            system_info['last_event'] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
    except Exception as e:
        print(red(f"Error retrieving last event: {e}"))

    # Récupération de la dernière MAJ
    try:
        reg = Registry.Registry(os.path.join(mount_path, 'Windows/System32/config/SOFTWARE'))

        possible_update_key_paths = [
            "Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install",
            "Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect",
            "Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Download",
            "Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Reboot Required"
        ]

        for path in possible_update_key_paths:
            try:
                key = reg.open(path)
                for value in key.values():
                    if value.name() == "LastSuccessTime":
                        system_info["last_update"] = value.value()
            except Registry.RegistryKeyNotFoundException:
                continue  # skip missing keys silently
    except Exception as e:
        print(red(f"[-] Error retrieving last update information: {e}"))



# Écriture des informations dans un fichier CSV
    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerow(system_info)
        print(green(f"System information has been written into {output_file}"))
    except Exception as e:
        print(red(f"[-] Error writting into the CSV: {e}"))

def get_windows_network_info(mount_path, computer_name):
    path_to_reg_hive = os.path.join(mount_path, 'Windows/System32/config/SYSTEM')
    output_file = script_path + "/" + result_folder + "/" + "windows_network_info.csv"
    print(yellow("[!] Retrieving network information"))
    try:
        reg = Registry.Registry(path_to_reg_hive)
    except Exception as e:
        print(yellow(f"[!] Could not read SYSTEM hive for network info ({e}) — skipping."))
        return
    # Initialisation des données
    network_info = []
    counter = 0
    try:
        key = reg.open("ControlSet001\\Services\\Tcpip\\Parameters\\Interfaces")
    except Registry.RegistryKeyNotFoundException:
        print(yellow("[!] Network interfaces key not found — skipping."))
        return

    for subkey in key.subkeys():
        interface_name = subkey.name()
        ip_address = None
        netmask = None
        gateway = None
        dns_server = None

        for value in subkey.values():
            if value.name() == "DhcpIPAddress" or value.name() == "IPAddress":
                ip_address = value.value()
            elif value.name() == "SubnetMask":
                netmask = value.value()
            elif value.name() == "DefaultGateway":
                gateway = value.value()
            elif value.name() == "NameServer":
                dns_server = value.value()

        # Ajouter les informations de l'interface au tableau
        network_info.append({
            'computer_name': computer_name,
            'interface': interface_name,
            'ip_address': ip_address,
            'netmask': netmask,
            'gateway': gateway,
            'dns_server': dns_server
        })
        counter += 1

    # Écriture dans le fichier CSV
    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=['computer_name', 'interface', 'ip_address', 'netmask', 'gateway', 'dns_server'])
            writer.writeheader()
            writer.writerows(network_info)
        if counter > 1:
            print(green(f"[+] Network information has been written into {output_file}"))
    except Exception as e:
        print(red(f"Erreur lors de l'écriture dans le fichier CSV: {e}"))

def get_startup_services(mount_path, computer_name):
    # Registry path for services
    services_path = "ControlSet001\\Services"
    output_file = os.path.join(script_path, result_folder, "windows_services.csv")
    print(yellow("[!] Retrieving Windows Services information..."))

    # Load the SYSTEM hive
    try:
        reg = Registry.Registry(os.path.join(mount_path, 'Windows/System32/config/SYSTEM'))
    except Exception as e:
        print(red(f"[-] Error loading SYSTEM hive: {e}"))
        return

    try:
        key = reg.open(services_path)
    except Registry.RegistryKeyNotFoundException:
        print(red(f"[-] Couldn't find the services key at {services_path}. Exiting..."))
        return

    # Open the output file to store the list of startup services
    counter = 0
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['computer_name', 'service_name', 'start_type'])
        writer.writeheader()

        # Iterate through the service subkeys
        for subkey in key.subkeys():
            try:
                service_name = subkey.name()
                # Check for the "Start" value
                start_value = subkey.value("Start").value()

                # Determine the start type
                if start_value in [0, 1, 2]:  # Boot Start, System Start, Automatic
                    start_type = ""
                    if start_value == 0:
                        start_type = "Boot Start"
                    elif start_value == 1:
                        start_type = "System Start"
                    elif start_value == 2:
                        start_type = "Automatic Start"

                    # Write the service information to the CSV
                    writer.writerow({'computer_name': computer_name, 'service_name': service_name, 'start_type': start_type})
                    counter += 1
            except Registry.RegistryValueNotFoundException:
                # If "Start" value is not found, skip the service
                continue
    if counter >= 1:
        print(green(f"[+] Windows services information has been written to {output_file}"))


def _get_ms_accounts(software_path):
    """
    Returns {username_lower: email} for accounts linked to a Microsoft account.
    Reads SOFTWARE\\Microsoft\\IdentityStore\\LogonCache (subkey name = email,
    SAMName value = local username). Falls back to LogonUI LastLoggedOnUser.
    """
    result = {}
    try:
        reg = Registry.Registry(software_path)
        try:
            cache = reg.open("Microsoft\\IdentityStore\\LogonCache")
            for provider in cache.subkeys():
                for entry in provider.subkeys():
                    try:
                        sam_name = entry.value("SAMName").value().lower()
                        email = entry.name()
                        if "@" in email:
                            result[sam_name] = email
                    except Exception:
                        pass
        except Exception:
            pass
        # Fallback: LogonUI (single last user)
        try:
            logonui = reg.open("Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI")
            last_user = ""
            for v in logonui.values():
                if v.name() == "LastLoggedOnUser":
                    last_user = v.value()
            if "@" in last_user:
                display = last_user.split("@")[0].lower().replace("microsoftaccount\\", "")
                if display not in result:
                    result[display] = last_user
        except Exception:
            pass
    except Exception:
        pass
    return result


def get_windows_users(mount_path, computer_name):
    print(yellow("[!] Retrieving Windows Users informations..."))
    try:
        sam_file      = os.path.join(mount_path, 'Windows/System32/config/SAM')
        software_file = os.path.join(mount_path, 'Windows/System32/config/SOFTWARE')
        regripper_path = "/usr/bin/regripper"
        output_file = os.path.join(script_path, result_folder, "windows_users.csv")

        ms_accounts = _get_ms_accounts(software_file) if os.path.isfile(software_file) else {}

        if os.path.exists(regripper_path):
            regripper_cmd = f"{regripper_path} -a -r {sam_file}"
            result_regripper = subprocess.run(regripper_cmd, shell=True, capture_output=True, text=True)
            output = result_regripper.stdout

            if not output.strip():
                print(red("[-] No output from regripper."))
                return

            lines = output.splitlines()
            users = []
            counter = 0
            with open(output_file, mode='w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=[
                    'computer_name', 'username', 'full_name', 'account_type',
                    'creation_date', 'last_login_date', 'login_count', 'rid',
                    'account_provider', 'linked_account',
                ])
                writer.writeheader()
                user_info = {}
                for line in lines:
                    if "Username" in line:
                        if user_info:
                            uname = user_info.get("username", "").lower()
                            email = ms_accounts.get(uname, "")
                            user_info["account_provider"] = "microsoft" if email else "local"
                            user_info["linked_account"]   = email
                            user_info["computer_name"]    = computer_name
                            users.append(user_info)
                            writer.writerow(user_info)
                            user_info = {}
                        user_info["username"] = line.split(":")[1].strip()
                    elif "Full Name" in line:
                        user_info["full_name"] = line.split(":")[1].strip()
                    elif "Account Type" in line:
                        user_info["account_type"] = line.split(":")[1].strip()
                    elif "Account Created" in line:
                        user_info["creation_date"] = line.split(":")[1].strip()
                    elif "Last Login Date" in line:
                        user_info["last_login_date"] = line.split(":")[1].strip()
                    elif "Login Count" in line:
                        user_info["login_count"] = line.split(":")[1].strip()
                    elif "Embedded RID" in line:
                        user_info["rid"] = line.split(":")[1].strip()

                if user_info:
                    uname = user_info.get("username", "").lower()
                    email = ms_accounts.get(uname, "")
                    user_info["account_provider"] = "microsoft" if email else "local"
                    user_info["linked_account"]   = email
                    user_info["computer_name"]    = computer_name
                    users.append(user_info)
                    writer.writerow(user_info)
                    counter += 1
        if counter >= 1:
            print(green(f"[+] Users informations have been written into {output_file}"))
    except Exception as e:
        print(red(f"[-] Error : {e}"))


def get_windows_groups(mount_path, computer_name):
    print(yellow("[!] Retrieving Windows Groups informations..."))
    try:
        sam_file = os.path.join(mount_path, 'Windows/System32/config/SAM')
        regripper_path = "/usr/bin/regripper"
        output_file = os.path.join(script_path, result_folder, "windows_groups.csv")

        if os.path.exists(regripper_path):
            regripper_cmd = f"{regripper_path} -a -r {sam_file}"
            result_regripper = subprocess.run(regripper_cmd, shell=True, capture_output=True, text=True)
            output = result_regripper.stdout

            # Vérifiez si l'output est vide
            if not output.strip():
                print(red("[-] No output from regripper."))
                return

            lines = output.splitlines()
            groups = []
            with open(output_file, mode='w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=['computer_name', 'groupname', 'last_write', 'users'])
                writer.writeheader()
                group_info = {}  # Dictionnaire pour stocker les infos groupes
                in_users_section = False  # Flag pour indiquer si on est dans la section "Users"
                users_list = []  # Liste des utilisateurs membres d'un groupe

                for line in lines:
                    line = line.strip()  # Nettoyer la ligne des espaces inutiles
                    # Vérifiez que la ligne contient bien un ":"
                    if ":" in line:
                        in_users_section = False  # Dès qu'on trouve un ":", on sort de la section "Users"
                        if "Group Name" in line:
                            if group_info:  # Ajouter les infos du groupe précédent
                                group_info["computer_name"] = computer_name  # Ajouter le nom de l'ordinateur
                                group_info["users"] = ";".join(users_list) if users_list else "None"  # Ajouter les membres
                                groups.append(group_info)
                                writer.writerow(group_info)
                                group_info = {}  # Réinitialiser pour le prochain groupe
                                users_list = []  # Réinitialiser la liste des utilisateurs
                            group_info["groupname"] = line.split(":")[1].strip()
                        elif "LastWrite" in line:
                            group_info["last_write"] = line.split(":")[1].strip()
                        elif "Users" in line:
                            users_value = line.split(":")[1].strip()
                            if users_value != "None":  # Si ce n'est pas "None", on commence à chercher les SIDs
                                in_users_section = True
                    elif in_users_section:  # On est dans la section "Users", on doit récupérer les SIDs
                        if line.startswith("S-1-"):  # Si la ligne commence par un SID
                            users_list.append(line)  # Ajouter le SID à la liste des utilisateurs

                # Ajouter le dernier groupe si nécessaire
                if group_info:
                    group_info["computer_name"] = computer_name
                    group_info["users"] = ";".join(users_list) if users_list else "None"
                    groups.append(group_info)
                    writer.writerow(group_info)

        print(green(f"[+] Groups informations have been written into {output_file}"))
    except Exception as e:
        print(red(f"Error: {e}"))

def get_windows_firewall_rules(mount_path, computer_name):
    firewall_paths = [
        "ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
        "CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
    ]
    print(yellow("[!] Retrieving Firewall rules..."))
    output_file = os.path.join(script_path, result_folder, "windows_firewall_rules.csv")

    csv_columns = ['computer_name', 'action', 'active', 'direction', 'protocol', 'profile', 'srcport', 'dstport', 'app', 'svc', 'rule_name', 'desc', 'embedctxt']

    try:
        reg = Registry.Registry(os.path.join(mount_path, 'Windows/System32/config/SYSTEM'))
    except Exception as e:
        print(red(f"Error loading SYSTEM hive: {e}"))
        return

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0
        for path in firewall_paths:
            try:
                key = reg.open(path)
            except Registry.RegistryKeyNotFoundException:
                print(yellow(f"Couldn't find the key {path}. Continuing...\n"))
                continue

            for value in key.values():
                rule_data = value.value().split('|')
                rule_dict = {}

                # Mapping fields to appropriate columns
                for item in rule_data:
                    if '=' in item:
                        k, v = item.split('=', 1)
                        # Mapping the keys to the corresponding CSV columns
                        if k == 'Action':
                            rule_dict['action'] = v
                        elif k == 'Active':
                            rule_dict['active'] = v
                        elif k == 'Dir':
                            rule_dict['direction'] = v
                        elif k == 'Protocol':
                            rule_dict['protocol'] = v
                        elif k == 'Profile':
                            rule_dict['profile'] = v
                        elif k == 'LPort':
                            rule_dict['srcport'] = v
                        elif k == 'RPort':
                            rule_dict['dstport'] = v
                        elif k == 'App':
                            rule_dict['app'] = v
                        elif k == 'Svc':
                            rule_dict['svc'] = v
                        elif k == 'Name':
                            rule_dict['rule_name'] = v
                        elif k == 'Desc':
                            rule_dict['desc'] = v
                        elif k == 'EmbedCtxt':
                            rule_dict['embedctxt'] = v

                # Add the computer name to the row
                rule_dict['computer_name'] = computer_name

                # Write the row to CSV, filling missing fields with empty strings
                writer.writerow({col: rule_dict.get(col, '') for col in csv_columns})
                counter += 1

    if counter >= 1:
        print(green(f"Firewall rules written to {output_file}"))
    else:
        print(yellow(f"{output_file} should be empty"))

def get_windows_installed_roles(mount_path, computer_name):
    # Définir le chemin du registre
    output_file = script_path + "/" + result_folder + "/" + "windows_roles.csv"
    #print(f"Role/Feature: {subkey.name()}")
    path_to_reg_hive = os.path.join(mount_path, 'Windows/System32/config/SOFTWARE')
    try:
        reg = Registry.Registry(path_to_reg_hive)
    except Exception as e:
        print(yellow(f"[!] Could not read SOFTWARE hive for Windows roles ({e}) — skipping."))
        return
    print(yellow("[!] Retrieving Windows Roles informations..."))

    # Définir le chemin de la clé de registre pour les rôles et fonctionnalités installés
    key_path = 'Microsoft\\ServerManager\\ServicingStorage\\ServerComponentCache'
    csv_columns = ['computer_name','role_name', 'install_state']
    try:
        key = reg.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        print(yellow("[!] ServerManager roles key not found — skipping."))
        return

    try:
        # Parcourir les sous-clés
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            for subkey in key.subkeys():
                install_state = None
                role_name = subkey.name()
                try:
                    if subkey.values():
                    # Parcourir les valeurs de chaque sous-clé pour trouver 'InstallState'
                        for value in subkey.values():
                            if value.name() == "InstallState":
                                install_state = value.value()
                            continue
                        writer.writerow({'computer_name': computer_name, 'role_name': role_name, 'install_state': install_state})
                    else:
                        continue
                        writer.writerow({'computer_name': computer_name, 'role_name': role_name, 'install_state': 'No value'})
                except Exception as e_bis:
                    writer.writerow({'computer_name': computer_name, 'role_name': role_name, 'install_state': 'No value'})
            print(green(f"Roles information have been written into {output_file}"))
    except Exception as e:
        print(red(f"[-] Error retrieving roles information : {e}"))

def get_windows_installed_programs(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "windows_installed_programs.csv"
    software_file = os.path.join(mount_path, 'Windows/System32/config/SOFTWARE')
    csv_columns = ['computer_name', 'program_name', 'program_version', 'install_date']
    print(yellow("[!] Retrieving installed programs"))

    regripper_path = "/usr/bin/regripper"  # Chemin vers regripper
    try:
        regripper_cmd = f"{regripper_path} -p uninstall -r {software_file}"
        result_regripper = subprocess.run(regripper_cmd, shell=True, capture_output=True, text=True)
        output = result_regripper.stdout

        # Vérifiez si l'output est vide
        if not output.strip():
            print(red("[-] No output from regripper."))
            return

        # Décomposition de l'output en lignes
        lines = output.splitlines()
        programs = []
        install_date = None
        counter = 0

        # Parcourir les lignes pour extraire les informations
        for line in lines:
            line = line.strip()

            # Identifier les lignes contenant les dates d'installation
            if "Z" in line and line.endswith("Z"):
                install_date = line.strip()
            elif "v." in line:
                # Extraction du nom et de la version du programme
                try:
                    program_name, program_version = line.rsplit(" v.", 1)
                    program_name = program_name.strip()
                    program_version = program_version.strip()

                    # Ajout des informations à la liste des programmes
                    programs.append({
                        'computer_name': computer_name,
                        'program_name': program_name,
                        'program_version': program_version,
                        'install_date': install_date
                    })
                    counter += 1
                except ValueError:
                    continue  # Ignore toute ligne qui ne correspond pas au format attendu

        # Écriture des informations dans le fichier CSV
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(programs)

        if counter >= 1:
            print(green(f"[+] Installed programs have been written into {output_file}"))
        else:
            print(yellow(f"{output_file} should be empty"))

    except Exception as e:
        print(red(f"[-] Error running regripper or writing output: {e}"))
        return

def get_windows_executed_programs(mount_path, computer_name):
    output_file = os.path.join(script_path, result_folder, "windows_executed_programs.csv")
    csv_columns = ['computer_name', 'filepath', 'executed_date']
    print(yellow("[!] Retrieving executed programs"))

    possible_amcache_path = [
        "Windows/AppCompat/Programs/Amcache.hve",
        "Windows/appcompat/Programs/Amcache.hve"
    ]
    counter = 0

    for amcache in possible_amcache_path:
        amcache_path = os.path.join(mount_path, amcache)
        if os.path.exists(amcache_path):
            try:
                regripper_path = "/usr/bin/regripper"
                if os.path.exists(regripper_path):
                    regripper_cmd = f"{regripper_path} -p amcache -r {amcache_path}"
                    result_regripper = subprocess.run(regripper_cmd, shell=True, capture_output=True, text=True)
                    output = result_regripper.stdout

                    if not output.strip():
                        print(red("[-] No output from regripper."))
                        return

                    lines = output.splitlines()
                    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
                        writer = csv.DictWriter(f, fieldnames=csv_columns)
                        writer.writeheader()
                        filepath = ""
                        executed_date = ""
                        for line in lines:
                            line = line.strip()

                            # Format 1: ".exe" and "LastWrite" on the same line
                            # (path can itself contain a ':' -- the drive letter --
                            # so this line is fully self-contained and must NOT also
                            # be fed to the generic Path:/LastWrite: fallback below,
                            # otherwise its naive "first colon" split latches onto the
                            # drive letter's ':' instead of the "LastWrite:" label and
                            # shifts the whole path into the executed_date column).
                            if ".exe" in line and "LastWrite" in line and "  " in line:
                                parts = line.split("  ", 1)
                                candidate_path = parts[0].strip()
                                candidate_date = parts[1].replace("LastWrite:", "").strip()
                                if candidate_path and candidate_date:
                                    writer.writerow({
                                        'computer_name': computer_name,
                                        'filepath': candidate_path,
                                        'executed_date': candidate_date
                                    })
                                    counter += 1
                                continue

                            # Format 2: Detected by "File Reference" line (multi-line entry)
                            if line.startswith("File Reference:"):
                                filepath = ""
                                executed_date = ""
                                continue

                            if line.startswith("LastWrite"):
                                executed_date = line.split(":", 1)[1].strip()
                            elif line.startswith("Path"):
                                filepath = line.split(":", 1)[1].strip()

                            # Write entry if both fields are populated
                            if filepath and executed_date:
                                writer.writerow({
                                    'computer_name': computer_name,
                                    'filepath': filepath,
                                    'executed_date': executed_date
                                })
                                counter += 1
                                filepath = None
                                executed_date = None

                if counter >= 1:
                    print(green(f"[+] Executed programs information have been written into {output_file}"))
                else:
                    print(yellow(f"[!] {output_file} should be empty"))

            except Exception as e:
                print(red(f"Error opening Amcache.hve at {amcache_path}: {e}"))
                continue


def get_windows_scheduled_tasks(mount_path, computer_name):
    tasks_dir = os.path.join(mount_path, "Windows/System32/Tasks")
    output_file = os.path.join(script_path, result_folder, "windows_scheduled_tasks.csv")
    csv_columns = ['computer_name', 'task_name', 'date', 'action', 'user', 'schedule', 'command']

    print(yellow("[!] Retrieving scheduled tasks from Tasks directory"))
    tasks = []
    target_tags = ["Date", "Author", "Triggers", "Enabled", "UserId", "Actions", "Exec", "Command"]
    counter = 0
    task_counter = 0

    try:
        # Parcourir les fichiers XML dans le répertoire des tâches
        for root_dir, _, files in os.walk(tasks_dir):
            for file in files:
                file_path = os.path.join(root_dir, file)
                task_counter += 1
                try:
                    tree = ET.parse(file_path)
                    root = tree.getroot()

                    task_data = {
                        'computer_name': computer_name,
                        'task_name': file,
                        'date' : None,
                        'action': None,
                        'user': None,
                        'schedule': None,
                        'command' : None
                    }

                    # Extraction des informations pertinentes
                    for elem in root.iter():
                        tag_name = elem.tag.split('}')[-1]
                        if tag_name in target_tags:
                            value = elem.text.strip() if elem.text else None
                            if tag_name == "UserId":
                                task_data['user'] = value
                            elif tag_name == "Actions":
                                task_data['action'] = value
                            elif tag_name == "Date":
                                task_data['date'] = value
                            elif tag_name == "Triggers":
                                task_data['schedule'] = value  # Vous pouvez affiner la gestion des déclencheurs ici
                            elif tag_name == "Command":
                                task_data['command'] = value

                    tasks.append(task_data)
                    counter += 1

                except Exception as e:
                    print(red(f"[-] Error parsing task file {file_path}: {e}"))

        # Écriture des informations dans le fichier CSV
        with open(output_file, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(tasks)

        if counter >= 1:
            print(green(f"[+] Scheduled tasks have been written into {output_file}"))
            #print(f"there is {task_counter} scheduled task")
        else:
            print(yellow(f"{output_file} should be empty."))

    except Exception as e:
        print(f"[-] Error retrieving scheduled tasks: {e}")

def serialize_entry(entry, computer_name, hive_name):
    return {
        'computer_name': computer_name,
        'hive': hive_name,
        'subkey_name': entry.subkey_name,
        'path': entry.path,
        'timestamp': entry.timestamp,
        'values_count': entry.values_count,
        'values': [
            {
                'name': v.name,
                'value': v.value,
                'value_type': v.value_type,
                'is_corrupted': v.is_corrupted
            } for v in entry.values
        ],
        'actual_path': entry.actual_path
    }


# Must be module-level for ProcessPoolExecutor pickling
def _dump_single_hive(args):
    """Process one hive file and write its keys to a CSV."""
    hive_path, computer_name, output_dir = args

    # Silence regipy inside each worker process
    logging.getLogger('regipy').setLevel(logging.CRITICAL)

    hive_name = os.path.basename(hive_path)

    if hive_name.upper() == 'NTUSER.DAT':
        username = os.path.basename(os.path.dirname(hive_path))
        csv_output = os.path.join(output_dir, f"{username}_{hive_name}.csv")
    else:
        csv_output = os.path.join(output_dir, f"{hive_name}.csv")

    fieldnames = [
        'computer_name', 'hive', 'subkey_name', 'path',
        'timestamp', 'values_count', 'values', 'actual_path',
    ]

    try:
        from regipy.registry import RegistryHive

        hive = RegistryHive(hive_path)
        buffer = []

        with open(csv_output, 'w', newline='', encoding='utf-8',
                  buffering=8 * 1024 * 1024) as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            try:
                for entry in hive.recurse_subkeys():
                    buffer.append(serialize_entry(entry, computer_name, hive_name))
                    if len(buffer) >= 5000:
                        writer.writerows(buffer)
                        buffer.clear()
            except Exception:
                pass  # Partial dump on corrupt hive — keep what we have

            if buffer:
                writer.writerows(buffer)

        return True, hive_name, csv_output

    except Exception as e:
        return False, hive_name, str(e)

def get_windows_full_registry(mount_path, computer_name):
    if automate:
        user_input = 'y'
        print(yellow("[!] --automate: dumping full registry keys."))
    else:
        user_input = input(
            "Do you want to dump the full registry KEYS ? It could be very long. (y/N) "
        ).strip().lower()

    if user_input != 'y':
        return

    output_dir = script_path + "/" + result_folder + "/"

    # Silence regipy once in the main process
    logging.getLogger('regipy').setLevel(logging.CRITICAL)

    os.makedirs(output_dir, exist_ok=True)

    # --- Collect hive paths ---------------------------------------------------
    hive_names = ['SYSTEM', 'SOFTWARE', 'SECURITY', 'SAM']
    hive_paths = [
        os.path.join(mount_path, 'Windows', 'System32', 'config', h)
        for h in hive_names
    ]

    user_dir = os.path.join(mount_path, 'Users')
    if not os.path.exists(user_dir):
        print(yellow(f"{user_dir} doesn't exist"))
    else:
        for root, _, files in os.walk(user_dir):
            for file in files:
                if file.upper() == 'NTUSER.DAT':
                    hive_paths.append(os.path.join(root, file))

    existing = []
    for p in hive_paths:
        if os.path.exists(p):
            existing.append(p)
        else:
            print(yellow(f"{p} doesn't exist"))

    if not existing:
        print(red("[-] No hive files found, aborting."))
        return

    # --- Parallel dump --------------------------------------------------------
    tasks = [(p, computer_name, output_dir) for p in existing]
    max_workers = min(len(tasks), os.cpu_count() or 1)

    print(yellow(f"[+] Dumping {len(tasks)} hive(s) with {max_workers} worker(s) ..."))

    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_dump_single_hive, t): t[0] for t in tasks}
        for future in as_completed(futures):
            ok, name, out = future.result()
            if ok:
                print(green(f"[+] {name} written in {out}"))
            else:
                print(red(f"[-] Error when dumping hive file : {out}"))


def convert_chrome_time(chrome_timestamp):
    """ Convert Webkit timestamp (microseconds since 1601) to human-readable date. """
    epoch_start = datetime(1601, 1, 1)
    return epoch_start + timedelta(microseconds=chrome_timestamp)

def convert_firefox_time(firefox_timestamp):
    """ Convert Unix timestamp in microseconds to human-readable date. """
    #return datetime.utcfromtimestamp(firefox_timestamp / 1000000)
    return datetime.fromtimestamp(firefox_timestamp / 1000000, timezone.utc)

def get_windows_browsing_history(mount_path, computer_name):
    output_file = script_path + "/" + result_folder + "/" + "windows_browsing_history.csv"
    csv_columns = ['computer_name', 'source', 'user', 'url_title', 'link', 'search_date']
    print(yellow("[!] Retrieving browsing history"))
    temp_file = "/tmp/temp_history.sqlite"

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0

        users_dir = os.path.join(mount_path, 'Users')
        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)

            # 1. Google Chrome
            chrome_history_path = os.path.join(user_dir, 'AppData/Local/Google/Chrome/User Data/Default/History')
            if os.path.exists(chrome_history_path):
                try:
                    conn = sqlite3.connect(chrome_history_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT urls.url, urls.title, visits.visit_time FROM urls, visits WHERE urls.id = visits.url")
                    for url, url_title, visit_time in cursor.fetchall():
                        visit_date = convert_chrome_time(visit_time)
                        writer.writerow({
                            'computer_name': computer_name, 'source': 'Chrome', 'user': user,
                            'link': url, 'url_title': url_title, 'search_date': visit_date
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(red(f"Error processing Chrome history: {e}"))

            # 2. Firefox
            firefox_profile_dir = os.path.join(user_dir, 'AppData/Roaming/Mozilla/Firefox/Profiles')
            if os.path.exists(firefox_profile_dir):
                for profile in os.listdir(firefox_profile_dir):
                    places_db = os.path.join(firefox_profile_dir, profile, 'places.sqlite')
                    if os.path.exists(places_db):
                        try:
                            shutil.copyfile(places_db, temp_file)
                            conn = sqlite3.connect(temp_file)
                            cursor = conn.cursor()
                            cursor.execute("""
                                SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date
                                FROM moz_places, moz_historyvisits
                                WHERE moz_places.id = moz_historyvisits.place_id
                            """)
                            for url, url_title, visit_time in cursor.fetchall():
                                try:
                                    visit_date = convert_firefox_time(visit_time)
                                    writer.writerow({
                                        'computer_name': computer_name, 'source': 'Firefox', 'user': user,
                                        'link': url, 'url_title': url_title, 'search_date': visit_date
                                    })
                                    counter += 1
                                except Exception as row_e:
                                    print(red(f"Error processing Firefox history row ({url}): {row_e}"))
                            conn.close()
                        except Exception as e:
                            print(red(f"Error processing Firefox history: {e}"))
                        finally:
                            if os.path.exists(temp_file):
                                os.remove(temp_file)

            # 3. Microsoft Edge
            edge_history_path = os.path.join(user_dir, 'AppData/Local/Microsoft/Edge/User Data/Default/History')
            if os.path.exists(edge_history_path):
                try:
                    conn = sqlite3.connect(edge_history_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT urls.url, urls.title, visits.visit_time FROM urls, visits WHERE urls.id = visits.url")
                    for url, url_title, visit_time in cursor.fetchall():
                        visit_date = convert_chrome_time(visit_time)
                        writer.writerow({
                            'computer_name': computer_name, 'source': 'Edge', 'user': user,
                            'link': url, 'url_title': url_title, 'search_date': visit_date
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(red(f"Error processing Edge history: {e}"))

                finally:
                    if os.path.exists(temp_file):
                        os.remove(temp_file)
                        #print(f"[+] Temporary file {temp_file} has been deleted.")

            # 4. Brave
            brave_history_path = os.path.join(user_dir, 'AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/History')
            if os.path.exists(brave_history_path):
                try:
                    conn = sqlite3.connect(brave_history_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT urls.url, urls.title, visits.visit_time FROM urls, visits WHERE urls.id = visits.url")
                    for url, url_title, visit_time in cursor.fetchall():
                        visit_date = convert_chrome_time(visit_time)
                        writer.writerow({
                            'computer_name': computer_name, 'source': 'Brave', 'user': user,
                            'link': url, 'url_title': url_title, 'search_date': visit_date
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(red(f"Error processing Brave history: {e}"))
    if counter >= 1:
        print(green(f"Browsing history has been written into {output_file}"))
    else:
        print(yellow(f"Browsing history {output_file} should be empty"))


def run_chromium_blob_decrypt(local_state_path, login_data_path, masterkey_file,
                               system_hive=None, security_hive=None, system_mk_dir=None, cng_dir=None):
    """
    Shells out to chromium_blob_decrypt.py (external script kept alongside
    MaT.py, not ported inline — it covers the full DPAPI/"v10"/App-Bound-
    Encryption "v20" (+ CNG key, Chrome 127+) decryption chain for Chromium
    credentials, which is too involved to re-host here) to decrypt a Login
    Data database's saved logins against an already-decrypted masterkey file.
    Only -t/-l/-m are required; the SYSTEM/SECURITY hives, SystemMasterkey
    directory and CNG directory are only needed for App-Bound-Encryption
    ("v20") blobs and are passed whenever they exist on the mounted image,
    best-effort — plain DPAPI/"v10" decryption still works without them.
    Returns a list of {'id', 'version', 'url', 'username', 'password'} dicts
    parsed from the script's stdout ('password' is the string "None" when
    that particular entry couldn't be decrypted), or [] on any failure
    (non-fatal — printed as a warning, not raised).
    """
    decrypt_script = os.path.join(os.path.dirname(__file__), "modules", "chromium_blob_decrypt.py")
    if not os.path.exists(decrypt_script):
        print(red("[-] chromium_blob_decrypt.py not found in modules/ — skipping DPAPI Chromium decryption."))
        return []

    cmd = ["python3", decrypt_script, "-t", local_state_path, "-l", login_data_path, "-m", masterkey_file]
    if system_hive and os.path.exists(system_hive):
        cmd += ["-e", system_hive]
    if security_hive and os.path.exists(security_hive):
        cmd += ["-u", security_hive]
    if system_mk_dir and os.path.isdir(system_mk_dir):
        cmd += ["-y", system_mk_dir]
    if cng_dir and os.path.isdir(cng_dir):
        cmd += ["--cng", cng_dir]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
    except Exception as e:
        print(red(f"[-] Error running chromium_blob_decrypt.py: {e}"))
        return []

    entries = []
    current = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("ID:"):
            current = {'id': line.split("ID:", 1)[1].strip()}
        elif line.startswith("Version:"):
            current['version'] = line.split("Version:", 1)[1].strip()
        elif line.startswith("URL:"):
            current['url'] = line.split("URL:", 1)[1].strip()
        elif line.startswith("Username:"):
            current['username'] = line.split("Username:", 1)[1].strip()
        elif line.startswith("Password:"):
            current['password'] = line.split("Password:", 1)[1].strip()
            entries.append(current)
            current = {}

    if not entries:
        print(yellow(f"[!] chromium_blob_decrypt.py returned no decrypted entries: {result.stderr.strip() or result.stdout.strip()}"))
    return entries


def get_windows_browsing_data(mount_path, computer_name, dpapi_masterkey_file=None):
    output_file = script_path + "/" + result_folder + "/" + "windows_browsing_data.csv"
    csv_columns = ['computer_name', 'source', 'user', 'ident', 'creds', 'platform', 'saved_date', 'source_file', 'profile']
    print(yellow("[!] Retrieving browsing data (saved logins)"))
    dpapi_masterkey_file = dpapi_masterkey_file if dpapi_masterkey_file and os.path.exists(dpapi_masterkey_file) else None
    if dpapi_masterkey_file:
        print(yellow(f"[!] DPAPI masterkey file loaded ({dpapi_masterkey_file}) — will attempt to decrypt Chromium credentials"))
        system_hive = os.path.join(mount_path, 'Windows/System32/config/SYSTEM')
        security_hive = os.path.join(mount_path, 'Windows/System32/config/SECURITY')
        system_mk_dir = os.path.join(mount_path, 'Windows/System32/Microsoft/Protect/S-1-5-18/User')
        cng_dir = os.path.join(mount_path, 'ProgramData/Microsoft/Crypto/SystemKeys')
    else:
        system_hive = security_hive = system_mk_dir = cng_dir = None

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0

        users_dir = os.path.join(mount_path, 'Users')
        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)

            # 1. Google Chrome logins
            chrome_login_path = os.path.join(user_dir, 'AppData/Local/Google/Chrome/User Data/Default/Login Data')
            if os.path.exists(chrome_login_path):
                try:
                    chrome_decrypted_by_id = {}
                    if dpapi_masterkey_file:
                        chrome_local_state = os.path.join(user_dir, 'AppData/Local/Google/Chrome/User Data/Local State')
                        if os.path.exists(chrome_local_state):
                            chrome_entries = run_chromium_blob_decrypt(
                                chrome_local_state, chrome_login_path, dpapi_masterkey_file,
                                system_hive, security_hive, system_mk_dir, cng_dir
                            )
                            chrome_decrypted_by_id = {e.get('id'): e.get('password') for e in chrome_entries}
                    conn = sqlite3.connect(chrome_login_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT id, origin_url, username_value, password_value, date_created FROM logins")
                    chrome_rows = cursor.fetchall()

                    for row in chrome_rows:
                        login_id, url, username, password, date_created = row
                        saved_date = convert_chrome_time(date_created)
                        decrypted = chrome_decrypted_by_id.get(str(login_id))
                        if decrypted and decrypted != "None":
                            password = decrypted
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Chrome (logins table)',
                            'user': user,
                            'ident': username,
                            'creds': password,  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': saved_date
                        })
                        counter += 1
                    cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                    chrome_rows = cursor.fetchall()
                    for row in chrome_rows:
                        url, username, update_time = row
                        saved_date = convert_chrome_time(update_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Chrome (stats table)',
                            'user': "",
                            'ident': username,
                            'creds': "",  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': update_time
                        })
                        counter += 1
 

                    conn.close()
                except Exception as e:
                    print(red(f"[-] Error processing Chrome logins for user {user}: {e}"))

            # 2. Mozilla Firefox logins
            firefox_login_path = os.path.join(user_dir, 'AppData/Roaming/Mozilla/Firefox/Profiles')
            if os.path.exists(firefox_login_path):
                try:
                    for profile in os.listdir(firefox_login_path):
                        login_db_path = os.path.join(firefox_login_path, profile, 'logins.json')
                        firefox_root = firefox_login_path.split("Profiles")[0]
                        temp_file = f"/tmp/logins_firefox_{hash(login_db_path)}.json"
                        try:
                            print(yellow("[!] Trying to decrypt Firefox credentials"))
                            # trouver le dossier racine "firefox"
                            #print(firefox_root)
                            decrypt_script = os.path.join(os.path.dirname(__file__), "modules", "firefox_decrypt.py")

                            try:
                                # 1. Lister les profils
                                list_profiles = subprocess.run(
                                    ["python3", decrypt_script, "-l", firefox_root],
                                    capture_output=True, text=True
                                )
                            
                                if list_profiles.returncode != 0:
                                    raise Exception(list_profiles.stderr.strip())
                            
                                profile_lines = [l for l in list_profiles.stdout.splitlines() if l.strip()]
                                nb_profiles = len(profile_lines)
                            
                                if nb_profiles == 0:
                                    print(red("[-] No Firefox profiles found"))
                                else:
                                    for idx in range(1, nb_profiles + 1):
                                        #print(yellow(f"[!] Decrypting profile {idx}/{nb_profiles}"))
                                        result = subprocess.run(
                                            ["python3", decrypt_script, "-n", "-c", str(idx), firefox_root],
                                            capture_output=True, text=True
                                        )
                             
                                        lines = result.stdout.splitlines()
                                        platform, ident, creds = "", "", ""
                                        for line in lines:
                                            if "Website:" in line:
                                                platform = line.split("Website:")[1].strip()
                                                #print(platform)
                                            elif "Username:" in line:
                                                ident = line.split("Username:")[1].strip(" '")
                                            elif "Password:" in line:
                                                creds = line.split("Password:")[1].strip(" '")
 
                                                writer.writerow({
                                                    'computer_name': computer_name,
                                                    'source': 'Firefox (decrypted)',
                                                    'user': user,
                                                    'ident': ident,
                                                    'creds': creds,
                                                    'platform': platform,
                                                    'saved_date': '',  # firefox_decrypt ne donne pas la date
                                                    'source_file': login_db_path,
                                                    'profile': profile
                                                })
                                                counter += 1
 
                            except Exception as e:
                                print(red(f"[-] Error decrypting with firefox_decrypt.py: {e}"))

                            ##mettre la référence chiffrée quand même
                            shutil.copyfile(login_db_path, temp_file)
                            with open(temp_file, 'r', encoding='utf-8') as jf:
                                data = json.load(jf)
                                logins = data.get('logins', [])
                                for entry in logins:
                                    ts = entry.get('timeCreated')
                                    saved = datetime.fromtimestamp(ts/1000).strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts, (int, float)) else ''
                                    writer.writerow({
                                        'computer_name': computer_name,
                                        'source': 'Firefox',
                                        'user': user,
                                        'ident': entry.get('usernameField', '') or entry.get('encryptedUsername', ''),
                                        'creds': entry.get('passwordField', '') or entry.get('encryptedPassword', ''),  # chiffré
                                        'platform': entry.get('hostname', ''),
                                        'saved_date': saved,
                                        'source_file': login_db_path,
                                        'profile': 'default'
                                    })
                                    counter += 1

                        except Exception as e:
                            print(red(f"[-] Error processing firefox browsing data: {e}"))



                        if os.path.exists(login_db_path):
                            with open(login_db_path, 'r', encoding='utf-8') as login_file:
                                logins = json.load(login_file).get('logins', [])
                                for login in logins:
                                    writer.writerow({
                                        'computer_name': computer_name,
                                        'source': 'Firefox',
                                        'user': user,
                                        'ident': login['usernameField'],
                                        'creds': login['passwordField'],  # Encrypted; requires further processing to decrypt
                                        'platform': login['hostname'],
                                        'saved_date': datetime.fromtimestamp(login['timeCreated'] / 1000).isoformat()
                                    })
                                    counter += 1

                except Exception as e:
                    print(red(f"[-] Error processing Firefox logins for user {user}: {e}"))

            # 3. Brave logins
            brave_login_path = os.path.join(user_dir, 'AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/Login Data')
            if os.path.exists(brave_login_path):
                try:
                    brave_decrypted_by_id = {}
                    if dpapi_masterkey_file:
                        brave_local_state = os.path.join(user_dir, 'AppData/Local/BraveSoftware/Brave-Browser/User Data/Local State')
                        if os.path.exists(brave_local_state):
                            brave_entries = run_chromium_blob_decrypt(
                                brave_local_state, brave_login_path, dpapi_masterkey_file,
                                system_hive, security_hive, system_mk_dir, cng_dir
                            )
                            brave_decrypted_by_id = {e.get('id'): e.get('password') for e in brave_entries}
                    conn = sqlite3.connect(brave_login_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT id, origin_url, username_value, password_value, date_created FROM logins")
                    brave_rows = cursor.fetchall()

                    for row in brave_rows:
                        login_id, url, username, password, date_created = row
                        saved_date = convert_chrome_time(date_created)
                        decrypted = brave_decrypted_by_id.get(str(login_id))
                        if decrypted and decrypted != "None":
                            password = decrypted
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Brave (logins table)',
                            'user': user,
                            'ident': username,
                            'creds': password,  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': saved_date
                        })
                        counter += 1
                    cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                    brave_rows = cursor.fetchall()
                    for row in brave_rows:
                        url, username, update_time = row
                        saved_date = convert_chrome_time(update_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Brave (stats table)',
                            'user': "",
                            'ident': username,
                            'creds': "",  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': update_time
                        })
                        counter += 1

                    conn.close()
                except Exception as e:
                    print(red(f"[-] Error processing Brave logins for user {user}: {e}"))

            # 4. Microsoft Edge logins
            edge_login_path = os.path.join(user_dir, 'AppData/Local/Microsoft/Edge/User Data/Default/Login Data')
            if os.path.exists(edge_login_path):
                try:
                    edge_decrypted_by_id = {}
                    if dpapi_masterkey_file:
                        edge_local_state = os.path.join(user_dir, 'AppData/Local/Microsoft/Edge/User Data/Local State')
                        if os.path.exists(edge_local_state):
                            edge_entries = run_chromium_blob_decrypt(
                                edge_local_state, edge_login_path, dpapi_masterkey_file,
                                system_hive, security_hive, system_mk_dir, cng_dir
                            )
                            edge_decrypted_by_id = {e.get('id'): e.get('password') for e in edge_entries}
                    conn = sqlite3.connect(edge_login_path)
                    cursor = conn.cursor()
                    cursor.execute("SELECT id, origin_url, username_value, password_value, date_created FROM logins")
                    edge_rows = cursor.fetchall()

                    for row in edge_rows:
                        login_id, url, username, password, date_created = row
                        saved_date = convert_chrome_time(date_created)
                        decrypted = edge_decrypted_by_id.get(str(login_id))
                        if decrypted and decrypted != "None":
                            password = decrypted
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Edge (logins table)',
                            'user': user,
                            'ident': username,
                            'creds': password,  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': saved_date
                        })
                        counter += 1
                    cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                    edge_rows = cursor.fetchall()
                    for row in edge_rows:
                        url, username, update_time = row
                        saved_date = convert_chrome_time(update_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Edge (stats table)',
                            'user': "",
                            'ident': username,
                            'creds': "",  # The password is encrypted; decryption may require OS-specific methods
                            'platform': url,
                            'saved_date': update_time
                        })
                        counter += 1

                    conn.close()
                except Exception as e:
                    print(red(f"[-] Error processing Edge logins for user {user}: {e}"))

    if counter >= 1:
        print(green(f"Browsing data has been written into {output_file}"))
    else:
        print(yellow(f"Browsing data {output_file} should be empty"))


def get_windows_browsing_hindsight(computer_name, mount_path):
    print(green(f"[+] Browsing artifacts (Hindsight)"))
    print(yellow(f"[!] Retrieving browser history..."))

    users_dir = os.path.join(mount_path, "Users")

    # Navigateurs + chemins relatifs
    browsers = {
        "chrome": "AppData/Local/Google/Chrome",
        "edge": "AppData/Local/Microsoft/Edge",
        "opera": "AppData/Local/Opera Software",
        "firefox": "AppData/Roaming/Mozilla/Firefox"
        # Safari non pertinent sur Windows
    }

    hindsight_script = "hindsight/hindsight.py"

    if not os.path.exists(users_dir):
        print(yellow(f"[!] {users_dir} not found"))
        return

    for user in os.listdir(users_dir):
        user_path = os.path.join(users_dir, user)

        if not os.path.isdir(user_path):
            continue

        for browser, rel_path in browsers.items():
            browser_path = os.path.join(user_path, rel_path)

            if os.path.exists(browser_path):
                output_name = script_path + "/" + result_folder + "/" + f"hindsight_{browser}"

                cmd = [
                    "python3",
                    hindsight_script,
                    "-i", browser_path,
                    "-f", "jsonl",
                    "-o", output_name
                ]

                print(f"[+] Running Hindsight for {browser} ({user})")

                try:
                    subprocess.run(cmd, capture_output=True, text=True)
                    # --- parsing du JSONL généré ---
                    jsonl_file = f"{output_name}.jsonl"
                    output_csv = os.path.join(script_path, result_folder, "windows_browser_indexeddb.csv")
                    csv_columns = ['computer_name', 'type', 'source', 'origin', 'key', 'value', 'indexeddb_database', 'date']
    
                    if os.path.exists(jsonl_file):
                        with open(output_csv, mode='a', newline='', encoding='utf-8') as f_out:
                            writer = csv.DictWriter(f_out, fieldnames=csv_columns)
                            writer.writeheader()

                            with open(jsonl_file, 'r', encoding='utf-8', errors='ignore') as f_in:
                                for line in f_in:
                                    try:
                                        data = json.loads(line)

                                        if data.get("source_long") != "Chrome IndexedDB":
                                            continue

                                        # extraction timestamp depuis message
                                        message = data.get("message", "")
                                        timestamp = ""
                                        match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', message)
                                        if match:
                                            try:
                                                #print(match)
                                                dt = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
                                                timestamp = dt.strftime("%Y-%m-%d %H:%M:%S")
                                            except:
                                                pass

                                        writer.writerow({
                                            'computer_name': computer_name,
                                            'type': data.get("source_long", ""),
                                            'source': data.get("profile", ""),
                                            'origin': data.get("origin", ""),
                                            'key': data.get("key", ""),
                                            'value': data.get("value", ""),
                                            'indexeddb_database': data.get("database", ""),
                                            'date': timestamp
                                        })

                                    except Exception as error:
                                        print(yellow(f"[!] Error during parsing : {error}"))
                                        continue
                except Exception as e:
                    print(red(f"[-] Error running Hindsight for {browser}: {e}"))

    print(green("[+] Hindsight extraction finished"))

def hayabusa_evtx(mount_path, computer_name):
    hayabusa_path = script_path + "/hayabusa/hayabusa"
    if automate:
        run_hayabusa = "yes"
        print(yellow("[!] --automate: launching Hayabusa."))
    else:
        run_hayabusa = input("Do you want to launch Hayabusa? (yes/no): ").strip().lower()

    if run_hayabusa == "yes":
        # Demander le nom du fichier de sortie
        if os.path.exists(hayabusa_path):
            output_file = script_path + "/" + result_folder + "/" + "hayabusa_output.csv"
            #json_output_file = script_path + "/" + result_folder + "/" + "hayabusa_output.jsonl"
            print("[+] Launching Hayabusa...")
            command = f"{hayabusa_path} dfir-timeline -d {mount_path}/Windows/System32/winevt/Logs -o {output_file} -C -w -s -T"
            #command = f"{hayabusa_path} dfir-timeline -d {mount_path}/Windows/System32/winevt/Logs -o {json_output_file} -C -w -s -T"
            os.system(command)
            df = pd.read_csv(output_file)
            df['Computer'] = computer_name
            df.to_csv(output_file, index=False, quoting=csv.QUOTE_ALL)

        else:
            print(f"[-] Hayabusa executable has to be in {script_path} folder.")


def _load_dpapi_masterkey_pool(masterkey_file):
    """Parse a GUID:key_hex:sha1_hex masterkey file → {guid_lower: key_bytes}."""
    pool = {}
    try:
        with open(masterkey_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(':')
                if len(parts) >= 2:
                    try:
                        pool[parts[0].strip().lower()] = bytes.fromhex(parts[1].strip())
                    except ValueError:
                        pass
    except Exception:
        pass
    return pool


def _decrypt_win_credential_file(cred_path, mk_pool):
    """
    Decrypt one Windows Credential Manager file using dpapick3 + impacket.
    Returns dict(target, username, password, cred_type) or None on failure.
    """
    try:
        from dpapick3 import blob as dpapi_blob_mod
        from impacket.dpapi import CredentialFile, CREDENTIAL_BLOB, DPAPI_BLOB

        with open(cred_path, 'rb') as f:
            raw = f.read()

        cf = CredentialFile(raw)
        dpapi = dpapi_blob_mod.DPAPIBlob(bytes(cf['Data']))

        mk_bytes = mk_pool.get(dpapi.mkguid.lower())
        if not mk_bytes:
            return None

        if not dpapi.decrypt(mk_bytes):
            return None

        cred = CREDENTIAL_BLOB(dpapi.cleartext)
        target   = cred['Target'].decode('utf-16le').rstrip('\x00')
        username = cred['Username'].decode('utf-16le').rstrip('\x00')
        try:
            password = cred['Unknown3'].decode('utf-16le').rstrip('\x00')
        except UnicodeDecodeError:
            password = cred['Unknown3'].hex()
        cred_type = cred['Type']
        return {'target': target, 'username': username, 'password': password, 'cred_type': cred_type}
    except Exception:
        return None


def get_windows_credentials(mount_path, computer_name, dpapi_masterkey_file=None):
    """
    Extract saved credentials into a single windows_credentials.csv:
      - TBAL/ARSO auto-logon passwords (LSA secrets)
      - WiFi saved passwords (WlanSvc profiles)
      - RDP saved servers + UsernameHint (NTUSER.DAT registry)
      - Windows Credential Manager blobs: RDP, SMB/NFS, Generic (DPAPI-decrypted
        if --dpapi-masterkey is provided)
    """
    try:
        import io
        import tempfile
        import xml.etree.ElementTree as ET
        from contextlib import redirect_stdout
        from impacket.examples.secretsdump import LocalOperations, LSASecrets
    except ImportError as e:
        print(red(f"[-] Missing dependency: {e} — pip install impacket"))
        return

    output_file   = os.path.join(script_path, result_folder, "windows_credentials.csv")
    fieldnames    = ['computer_name', 'cred_type', 'user', 'target',
                     'username', 'password', 'notes', 'source']
    all_creds     = []

    def _row(cred_type, user='', target='', username='', password='', notes='', source=''):
        return {'computer_name': computer_name, 'cred_type': cred_type,
                'user': user, 'target': target, 'username': username,
                'password': password, 'notes': notes, 'source': source}

    system_hive   = os.path.join(mount_path, 'Windows/System32/config/SYSTEM')
    security_hive = os.path.join(mount_path, 'Windows/System32/config/SECURITY')

    # ── 1. TBAL / ARSO (LSA secrets) ─────────────────────────────────────────
    print(yellow("[!] Extracting Windows credentials (TBAL/ARSO + WiFi + Credential Manager)..."))

    def _extract_utf16_password(blob):
        best = ''
        i = 0
        while i < len(blob) - 1:
            if blob[i + 1] == 0x00 and 0x20 <= blob[i] <= 0x7E:
                j, chars = i, []
                while j + 1 < len(blob) and blob[j + 1] == 0x00 and 0x20 <= blob[j] <= 0x7E:
                    chars.append(chr(blob[j]))
                    j += 2
                word = ''.join(chars)
                if len(word) > len(best):
                    best = word
                i = j
            else:
                i += 1
        return best if len(best) >= 4 else None

    if os.path.exists(system_hive) and os.path.exists(security_hive):
        def _secret_callback(secret_type, secret):
            name = str(secret_type)
            if 'TBAL' not in name.upper():
                return
            blob     = secret if isinstance(secret, bytes) else secret.encode('latin-1')
            password = _extract_utf16_password(blob)
            if password:
                print(green(f"[+] TBAL: {name} → {password}"))
                all_creds.append(_row('TBAL', password=password, notes=name, source='LSA'))

        def _parse_stdout_secrets(output):
            import re as _re
            for line in output.splitlines():
                if 'TBAL' not in line.upper():
                    continue
                m = _re.match(r'^(\S+)\s*:\s*(?:0x)?([0-9a-fA-F]+)', line.strip())
                if m:
                    _secret_callback(m.group(1), bytes.fromhex(m.group(2)))

        tmp_dir = tempfile.mkdtemp(prefix='mat_tbal_')
        try:
            sys_copy = os.path.join(tmp_dir, 'SYSTEM')
            sec_copy = os.path.join(tmp_dir, 'SECURITY')
            shutil.copy2(system_hive,   sys_copy)
            shutil.copy2(security_hive, sec_copy)
            try:
                local_ops = LocalOperations(sys_copy)
                boot_key  = local_ops.getBootKey()
                print(green(f"[+] Boot key: {binascii.hexlify(boot_key).decode()}"))
                lsa = LSASecrets(sec_copy, boot_key, None, isRemote=False)
                try:
                    lsa.dumpSecrets(_secret_callback)
                except TypeError:
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        lsa.dumpSecrets()
                    _parse_stdout_secrets(buf.getvalue())
            except Exception as e:
                print(yellow(f"[!] TBAL extraction failed: {e}"))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
    else:
        print(yellow("[!] SYSTEM/SECURITY hive missing — skipping TBAL"))

    # ── 2. WiFi saved passwords (WlanSvc XML profiles) ───────────────────────
    wlan_base = os.path.join(mount_path, 'ProgramData', 'Microsoft', 'Wlansvc',
                             'Profiles', 'Interfaces')
    if os.path.isdir(wlan_base):
        NS = 'http://www.microsoft.com/networking/WLAN/profile/v1'
        for iface_guid in os.listdir(wlan_base):
            iface_dir = os.path.join(wlan_base, iface_guid)
            if not os.path.isdir(iface_dir):
                continue
            for xml_file in os.listdir(iface_dir):
                if not xml_file.endswith('.xml'):
                    continue
                xml_path = os.path.join(iface_dir, xml_file)
                try:
                    tree = ET.parse(xml_path)
                    root = tree.getroot()
                    ssid_el = root.find(f'.//{{{NS}}}SSID/{{{NS}}}name')
                    ssid = ssid_el.text.strip() if ssid_el is not None else xml_file[:-4]
                    protected_el = root.find(f'.//{{{NS}}}sharedKey/{{{NS}}}protected')
                    key_el       = root.find(f'.//{{{NS}}}sharedKey/{{{NS}}}keyMaterial')
                    if key_el is None:
                        continue
                    key_material = key_el.text.strip() if key_el.text else ''
                    is_protected = (protected_el is not None and
                                    protected_el.text.strip().lower() == 'true')
                    if is_protected:
                        # DPAPI-protected with SYSTEM key — store hex, note encryption
                        all_creds.append(_row('WiFi', target=ssid,
                                              notes='DPAPI-encrypted', password=key_material,
                                              source=xml_path))
                        print(yellow(f"[!] WiFi {ssid}: DPAPI-encrypted key material"))
                    else:
                        all_creds.append(_row('WiFi', target=ssid,
                                              password=key_material, source=xml_path))
                        print(green(f"[+] WiFi {ssid}: {key_material}"))
                except Exception as e:
                    print(yellow(f"[!] Could not parse WiFi profile {xml_path}: {e}"))

    # ── 3. Per-user: RDP registry hint + Credential Manager blobs ────────────
    mk_pool   = _load_dpapi_masterkey_pool(dpapi_masterkey_file) if dpapi_masterkey_file else {}
    users_dir = os.path.join(mount_path, 'Users')
    if not os.path.isdir(users_dir):
        _write_creds()
        return

    # Map RDP hostname → row index for later enrichment with decrypted creds
    rdp_index = {}

    for user_dir in sorted(os.listdir(users_dir)):
        if user_dir in ('Default', 'Default User', 'Public', 'All Users'):
            continue
        user_path = os.path.join(users_dir, user_dir)
        if not os.path.isdir(user_path):
            continue

        # 3a. RDP saved servers (registry — always available)
        ntuser_path = os.path.join(user_path, 'NTUSER.DAT')
        if os.path.exists(ntuser_path):
            try:
                reg     = Registry.Registry(ntuser_path)
                ts_key  = reg.open('Software\\Microsoft\\Terminal Server Client\\Servers')
                for srv_key in ts_key.subkeys():
                    hostname = srv_key.name()
                    hint = ''
                    try:
                        hint = srv_key.value('UsernameHint').value()
                    except Exception:
                        pass
                    row = _row('RDP', user=user_dir, target=hostname,
                               notes=f'hint:{hint}' if hint else '', source=ntuser_path)
                    rdp_index[(user_dir, hostname.lower())] = len(all_creds)
                    all_creds.append(row)
                    print(green(f"[+] RDP {hostname}  hint={hint or '(none)'}  [{user_dir}]"))
            except Registry.RegistryKeyNotFoundException:
                pass
            except Exception as e:
                print(yellow(f"[!] Terminal Server Client key unreadable for {user_dir}: {e}"))

        # 3b. Credential Manager blobs — scan always, decrypt if masterkey available
        for cred_subdir in ('AppData/Roaming/Microsoft/Credentials',
                            'AppData/Local/Microsoft/Credentials'):
            cred_dir = os.path.join(user_path, *cred_subdir.split('/'))
            if not os.path.isdir(cred_dir):
                continue
            for cred_fname in os.listdir(cred_dir):
                cred_path = os.path.join(cred_dir, cred_fname)
                if not os.path.isfile(cred_path):
                    continue

                # Always try to parse the DPAPI blob to get mkguid + raw bytes
                mkguid    = ''
                blob_hex  = ''
                try:
                    from dpapick3 import blob as _dpapi_blob_mod
                    with open(cred_path, 'rb') as _f:
                        _raw = _f.read()
                    from impacket.dpapi import CredentialFile as _CF
                    _cf   = _CF(_raw)
                    _blob = _dpapi_blob_mod.DPAPIBlob(bytes(_cf['Data']))
                    mkguid   = _blob.mkguid
                    blob_hex = bytes(_cf['Data']).hex()
                except Exception:
                    blob_hex = open(cred_path, 'rb').read().hex() if os.path.isfile(cred_path) else ''

                # Attempt decryption
                res = _decrypt_win_credential_file(cred_path, mk_pool) if mk_pool else None

                if res:
                    target   = res['target']
                    username = res['username']
                    password = res['password']
                    t_upper  = target.upper()

                    if t_upper.startswith('TERMSRV/'):
                        host = target.split('/', 1)[1]
                        key  = (user_dir, host.lower())
                        if key in rdp_index:
                            row = all_creds[rdp_index[key]]
                            row['username'] = username
                            row['password'] = password
                            row['notes']    = (row['notes'] + '|blob:decrypted').lstrip('|')
                            print(green(f"[+] RDP cred decrypted: {host}  {username}"))
                            continue
                        cred_type = 'RDP'
                    elif target.startswith('\\\\') or t_upper.startswith('DOMAIN:'):
                        cred_type = 'SMB/NFS'
                    else:
                        cred_type = 'Generic'

                    all_creds.append(_row(cred_type, user=user_dir, target=target,
                                          username=username, password=password,
                                          source=cred_path))
                    print(green(f"[+] {cred_type} cred decrypted: {target}  {username}"))
                else:
                    # Blob exists but cannot be decrypted — store raw hex
                    notes = f'mkguid:{mkguid}|undecrypted' if mkguid else 'undecrypted'
                    all_creds.append(_row('CredBlob', user=user_dir,
                                          password=blob_hex, notes=notes,
                                          source=cred_path))
                    print(yellow(f"[!] CredBlob found (undecrypted)  mkguid={mkguid or '?'}  [{user_dir}]"))

        # Mark RDP registry rows that have no matching blob at all
        for key, idx in rdp_index.items():
            if key[0] == user_dir:
                row = all_creds[idx]
                if not row['password'] and 'blob:decrypted' not in row.get('notes', ''):
                    row['notes'] = (row['notes'] + '|no_saved_cred').lstrip('|')

    # ── Write all to windows_credentials.csv ─────────────────────────────────
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_creds)

    if all_creds:
        by_type = {}
        for r in all_creds:
            by_type[r['cred_type']] = by_type.get(r['cred_type'], 0) + 1
        summary = ', '.join(f"{v} {k}" for k, v in sorted(by_type.items()))
        print(green(f"[+] {len(all_creds)} credential(s) written to {output_file} ({summary})"))
    else:
        print(yellow("[!] No credentials found"))


def get_windows_RCT(mount_path, computer_name):
    """
    Detect the main Remote Control Tools (RCT) on a Windows image: AnyDesk,
    TeamViewer, ScreenConnect / ConnectWise Control, VNC (TightVNC/
    UltraVNC/RealVNC), Chrome Remote Desktop and RustDesk.

    For each tool found (machine-wide install under ProgramData/Program
    Files, or per-user install under Users/<user>/AppData), records its
    configuration file, its log file, and — best-effort, since formats
    change across versions — the ID or email tied to the installation.
    """
    print(yellow("[!] Looking for Remote Control Tools (RCT) ..."))
    output_file = os.path.join(script_path, result_folder, "windows_rct.csv")
    csv_columns = ['computer_name', 'remote_app', 'configuration_file', 'log_file', 'identifiant']

    users_dir = os.path.join(mount_path, 'Users')
    users = []
    if os.path.isdir(users_dir):
        users = [u for u in os.listdir(users_dir) if os.path.isdir(os.path.join(users_dir, u))]

    def _first_existing(entries):
        """entries: list of {"scope": "machine"|"user", "rel": <relative glob pattern>}."""
        for entry in entries:
            if entry["scope"] == "user":
                for user in users:
                    pattern = os.path.join(mount_path, "Users", user, entry["rel"])
                    matches = sorted(glob.glob(pattern))
                    if matches:
                        return matches[0]
            else:
                pattern = os.path.join(mount_path, entry["rel"])
                matches = sorted(glob.glob(pattern))
                if matches:
                    return matches[0]
        return ""

    def _extract_id(path, regex):
        if not path or not regex:
            return ""
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            m = re.search(regex, content)
            return m.group(1).strip() if m else ""
        except Exception:
            return ""

    rct_tools = [
        {
            "name": "AnyDesk",
            "configs": [
                {"scope": "machine", "rel": "ProgramData/AnyDesk/system.conf"},
                {"scope": "user", "rel": "AppData/Roaming/AnyDesk/user.conf"},
            ],
            "logs": [
                {"scope": "machine", "rel": "ProgramData/AnyDesk/ad.trace"},
                {"scope": "user", "rel": "AppData/Roaming/AnyDesk/ad.trace"},
            ],
            "id_regex": r'ad\.anynet\.id=(\d+)',
        },
        {
            "name": "TeamViewer",
            "configs": [
                {"scope": "machine", "rel": "Program Files/TeamViewer/TeamViewer*.ini"},
                {"scope": "machine", "rel": "Program Files (x86)/TeamViewer/TeamViewer*.ini"},
            ],
            "logs": [
                {"scope": "machine", "rel": "Program Files/TeamViewer/Logfiles/TeamViewer*_Logfile.log"},
                {"scope": "machine", "rel": "Program Files (x86)/TeamViewer/Logfiles/TeamViewer*_Logfile.log"},
            ],
            "id_regex": r'ClientID=(\d+)',
        },
        {
            "name": "ScreenConnect",
            "configs": [
                {"scope": "machine", "rel": "Program Files (x86)/ScreenConnect Client*/user.config"},
                {"scope": "machine", "rel": "Program Files/ScreenConnect Client*/user.config"},
                {"scope": "machine", "rel": "ProgramData/ScreenConnect Client*/user.config"},
            ],
            "logs": [
                {"scope": "machine", "rel": "Program Files (x86)/ScreenConnect Client*/ScreenConnect.ClientService.log"},
                {"scope": "machine", "rel": "Program Files/ScreenConnect Client*/ScreenConnect.ClientService.log"},
            ],
            # the client install token embeds the operator's connection string,
            # which usually carries an 'e=<email>' query param
            "id_regex": r'[?&]e=([^&"\'<>\s]+)',
        },
        {
            "name": "VNC",
            "configs": [
                {"scope": "machine", "rel": "Program Files/uvnc bvba/UltraVNC/ultravnc.ini"},
                {"scope": "machine", "rel": "Program Files (x86)/uvnc bvba/UltraVNC/ultravnc.ini"},
                {"scope": "machine", "rel": "Program Files/TightVNC/tvnserver.ini"},
                {"scope": "machine", "rel": "Program Files (x86)/TightVNC/tvnserver.ini"},
                {"scope": "machine", "rel": "Program Files/RealVNC/VNC Server/config.d/*"},
            ],
            "logs": [
                {"scope": "machine", "rel": "Program Files/uvnc bvba/UltraVNC/debug.log"},
                {"scope": "machine", "rel": "ProgramData/RealVNC-Service/vncserver.log"},
            ],
            # VNC is password-based, no account/ID tied to the install
            "id_regex": None,
        },
        {
            "name": "Chrome Remote Desktop",
            "configs": [
                {"scope": "machine", "rel": "ProgramData/Google/Chrome Remote Desktop/host#*.json"},
            ],
            "logs": [
                {"scope": "machine", "rel": "ProgramData/Google/Chrome Remote Desktop/host*.log"},
                {"scope": "user", "rel": "AppData/Local/Google/Chrome Remote Desktop/host*.log"},
            ],
            # host config JSON stores the linked Google account under xmpp_login
            "id_regex": r'"xmpp_login"\s*:\s*"([^"]+)"',
        },
        {
            "name": "RustDesk",
            "configs": [
                {"scope": "machine", "rel": "ProgramData/RustDesk/config/RustDesk2.toml"},
                {"scope": "user", "rel": "AppData/Roaming/RustDesk/config/RustDesk2.toml"},
            ],
            "logs": [
                {"scope": "machine", "rel": "ProgramData/RustDesk/log/*.log"},
                {"scope": "user", "rel": "AppData/Roaming/RustDesk/log/*.log"},
            ],
            "id_regex": r'^\s*id\s*=\s*[\'"]?(\d+)[\'"]?',
        },
    ]

    detections = []
    try:
        for tool in rct_tools:
            config_found = _first_existing(tool["configs"])
            log_found = _first_existing(tool["logs"])

            if not config_found and not log_found:
                continue

            identifiant = _extract_id(config_found, tool["id_regex"]) or _extract_id(log_found, tool["id_regex"])

            print(green(f"[+] {tool['name']} remote control tool detected"))
            detections.append({
                "computer_name": computer_name,
                "remote_app": tool["name"],
                "configuration_file": config_found,
                "log_file": log_found,
                "identifiant": identifiant,
            })

        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(detections)

    except Exception as e:
        print(red(f"[-] Error retrieving remote control tools information: {e}"))

    if detections:
        print(green(f"[+] Remote Control Tools information has been written into {output_file}"))
    else:
        print(yellow("[!] No known Remote Control Tool detected"))


def _read_anydesk_text(path):
    """
    Read an AnyDesk log/trace file and return its decoded text, auto-
    detecting the encoding: connection_trace.txt is written UTF-16LE with
    NO byte-order-mark, while ad.trace/ad_svc.trace/system.conf/user.conf
    are plain UTF-8 — decoding the former as UTF-8 doesn't raise (0x00 is
    valid UTF-8) but silently mangles every line (a NUL between each
    letter), so it never matches anything downstream.
    """
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="ignore")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="ignore")
    # Heuristic: no BOM but every other byte is 0x00 in the first bytes
    # (ASCII text stored as UTF-16LE) -> Windows default when no BOM is written.
    sample = raw[:32]
    if len(sample) >= 4 and sample[1::2].count(0) >= len(sample[1::2]) - 1:
        return raw.decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _parse_anydesk_ad_trace(trace_paths):
    """
    Correlate each incoming AnyDesk session with the remote IP address seen
    just before it, by scanning ad.trace and/or ad_svc.trace. Lines look
    like:

        info 2022-08-24 00:11:24.676 lsvc 2324 2328 20 anynet.any_socket
             — Logged in from 107.152.37.7:3460 on relay 30eb2fb5.
        info 2022-08-24 00:11:25.627 back 2472 2496 app.backend_session
             — Incoming session request: gh0st (462253849)

    The "Logged in from ... on relay ..." line (subsystem anynet.any_socket,
    "lsvc" module) carries the remote peer's source IP; the "Incoming
    session request: <alias> (<id>)" line (app.backend_session, "back"
    module) carries the AnyDesk ID/alias for that same session, ~1s later.

    AnyDesk splits network-level logging (ad_svc.trace, the background
    service) from session-level logging (ad.trace, per-user) depending on
    how it's running, and which line type lands in which file isn't
    consistently documented — so trace_paths accepts BOTH candidate files
    for a given AnyDesk install and correlates events by their own embedded
    timestamp (nearest preceding IP event within 10s), rather than assuming
    both line types share one file in read order.

    NOTE: this only covers *incoming* sessions. AnyDesk's trace format for
    the outgoing/initiating side isn't publicly documented anywhere we
    could confirm, so outgoing connections are not resolved here.

    trace_paths: iterable of candidate file paths (missing ones are skipped).
    Returns a dict keyed by (date, "HH:MM", remote_id) -> ip, matching the
    coarser minute-level granularity of connection_trace.txt.
    """
    # The log-level column ("info"/"warning") is right-aligned/padded with
    # leading spaces, e.g. "   info 2026-01-18 ..." vs "warning 2026-01-18
    # ..." — so the line does NOT necessarily start with a non-whitespace
    # char; anchor on optional leading whitespace instead of \S+ directly.
    ip_re = re.compile(
        r'^\s*\S+\s+(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+'
        r'.*Logged in from\s+(?P<ip>[^:\s]+):\d+\s+on relay'
    )
    session_re = re.compile(
        r'^\s*\S+\s+(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+'
        r'.*Incoming session request:\s+(?P<alias>.+?)\s+\((?P<id>\d+)\)'
    )
    MAX_LAG_SECONDS = 10

    ip_events = []       # [(datetime, ip)]
    session_events = []  # [(datetime, date_str, "HH:MM", remote_id)]

    for path in trace_paths:
        if not path or not os.path.isfile(path):
            continue
        try:
            for line in _read_anydesk_text(path).splitlines():
                m_ip = ip_re.search(line)
                if m_ip:
                    try:
                        ts = datetime.strptime(f"{m_ip.group('date')} {m_ip.group('time')}", "%Y-%m-%d %H:%M:%S")
                        ip_events.append((ts, m_ip.group("ip")))
                    except ValueError:
                        pass
                    continue
                m_sess = session_re.search(line)
                if m_sess:
                    try:
                        ts = datetime.strptime(f"{m_sess.group('date')} {m_sess.group('time')}", "%Y-%m-%d %H:%M:%S")
                        session_events.append((ts, m_sess.group("date"), m_sess.group("time")[:5], m_sess.group("id")))
                    except ValueError:
                        pass
        except Exception as e:
            print(red(f"[-] Error reading {path}: {e}"))

    ip_lookup = {}
    for sess_ts, date_str, hhmm_str, remote_id in session_events:
        best_ip, best_delta = "", None
        for ip_ts, ip in ip_events:
            delta = (sess_ts - ip_ts).total_seconds()
            if 0 <= delta <= MAX_LAG_SECONDS and (best_delta is None or delta < best_delta):
                best_delta, best_ip = delta, ip
        if best_ip:
            ip_lookup.setdefault((date_str, hhmm_str, remote_id), best_ip)

    return ip_lookup


def get_windows_rct_connections(mount_path, computer_name):
    """
    Review AnyDesk's connection_trace.txt (machine-wide under ProgramData
    and per-user under Users\\<user>\\AppData\\Roaming\\AnyDesk) to list
    every recorded connection with its direction, enriched with the remote
    IP address cross-referenced from ad.trace (same directory) when
    available.

    connection_trace.txt lines look like:
        Incoming    2022-03-18, 02:50    User    732092099    732092099
        Outgoing    2022-03-18, 03:12    User    845213960    845213960

    connection_trace.txt itself records AnyDesk IDs/aliases, not IP
    addresses. 'src'/'dst' are built from the local machine's own AnyDesk ID
    (read from system.conf/user.conf next to the trace file, falling back
    to computer_name if not found) and the remote AnyDesk ID/alias found on
    the line, oriented according to Incoming/Outgoing. 'ip' is filled in for
    incoming connections only, by matching (date, HH:MM, remote_id) against
    sessions parsed out of ad.trace — see _parse_anydesk_ad_trace() for why
    outgoing connections are left without an IP.
    """
    print(yellow("[!] Reviewing AnyDesk connection_trace.txt ..."))
    output_file = os.path.join(script_path, result_folder, "windows_rct_connections.csv")
    csv_columns = ['computer_name', 'src', 'dst', 'connection_date', 'ip']

    def _local_anydesk_id(anydesk_dir):
        for conf_name in ("system.conf", "user.conf"):
            conf_path = os.path.join(anydesk_dir, conf_name)
            if not os.path.isfile(conf_path):
                continue
            try:
                content = _read_anydesk_text(conf_path)
                m = re.search(r'ad\.anynet\.id=(\d+)', content)
                if m:
                    return m.group(1)
            except Exception:
                continue
        return None

    def _parse_trace_file(trace_path, local_identity, ip_lookup, rows):
        try:
            for line in _read_anydesk_text(trace_path).splitlines():
                parts = line.split()
                if len(parts) < 5:
                    continue

                direction = parts[0].strip().lower()
                if direction not in ("incoming", "outgoing"):
                    continue

                date_str = parts[1].rstrip(',')
                time_str = parts[2]
                connection_date = f"{date_str} {time_str}"

                remote_id = parts[4]
                remote_alias = parts[5] if len(parts) >= 6 else remote_id
                remote_identity = remote_id if remote_alias == remote_id else f"{remote_id} ({remote_alias})"

                ip = ""
                if direction == "incoming":
                    src, dst = remote_identity, local_identity
                    ip = ip_lookup.get((date_str, time_str, remote_id), "")
                else:
                    src, dst = local_identity, remote_identity

                rows.append({
                    "computer_name": computer_name,
                    "src": src,
                    "dst": dst,
                    "connection_date": connection_date,
                    "ip": ip,
                })
        except Exception as e:
            print(red(f"[-] Error reading {trace_path}: {e}"))

    rows = []
    try:
        # Machine-wide (AnyDesk running as a service)
        machine_dir = os.path.join(mount_path, "ProgramData", "AnyDesk")
        trace_path = os.path.join(machine_dir, "connection_trace.txt")
        if os.path.isfile(trace_path):
            local_identity = _local_anydesk_id(machine_dir) or computer_name
            ip_lookup = _parse_anydesk_ad_trace([
                os.path.join(machine_dir, "ad_svc.trace"),
                os.path.join(machine_dir, "ad.trace"),
            ])
            _parse_trace_file(trace_path, local_identity, ip_lookup, rows)

        # Per-user (AnyDesk running in user/portable mode)
        users_dir = os.path.join(mount_path, "Users")
        if os.path.isdir(users_dir):
            for user in os.listdir(users_dir):
                user_dir = os.path.join(users_dir, user, "AppData", "Roaming", "AnyDesk")
                trace_path = os.path.join(user_dir, "connection_trace.txt")
                if os.path.isfile(trace_path):
                    local_identity = _local_anydesk_id(user_dir) or computer_name
                    ip_lookup = _parse_anydesk_ad_trace([
                        os.path.join(user_dir, "ad.trace"),
                        os.path.join(user_dir, "ad_svc.trace"),
                    ])
                    _parse_trace_file(trace_path, local_identity, ip_lookup, rows)

        with open(output_file, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(rows)

    except Exception as e:
        print(red(f"[-] Error retrieving AnyDesk connection trace: {e}"))

    if rows:
        print(green(f"[+] AnyDesk connections have been written into {output_file} ({len(rows)} entries)"))
    else:
        print(yellow(f"No AnyDesk connections found, {output_file} should be empty"))


def get_windows_connections(mount_path, computer_name):
    """Extract RDP/SMB connections from hayabusa_output.csv and enrich IPs in background."""
    hayabusa_file = os.path.join(script_path, result_folder, "hayabusa_output.csv")
    output_file   = os.path.join(script_path, result_folder, "windows_connections.csv")
    print(yellow("[!] Extracting Windows connections from Hayabusa output..."))

    CONNECTION_EIDS = {4624, 21, 22, 24, 25, 39, 4634, 4647}
    OUTGOING_EIDS = {1025, 1026, 1027}

    _re_ip = re.compile(
        r'(?:SrcIP|IpAddress|SourceNetworkAddress|ClientAddress|srcIp|Ip)\s*:\s*'
        r'((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})',
        re.IGNORECASE,
    )
    _re_user = re.compile(
        r'(?:TargetUser|User|SubjectUser|SrcUser)\s*:\s*([^\s¦|,]+)',
        re.IGNORECASE,
    )

    if not os.path.exists(hayabusa_file):
        print(yellow(f"[!] {hayabusa_file} not found — skipping Windows connections."))
        return

    try:
        df_hay = pd.read_csv(hayabusa_file, low_memory=False)
    except Exception as e:
        print(red(f"[-] Cannot read {hayabusa_file}: {e}"))
        return

    try:
        df_hay["EventID"] = pd.to_numeric(df_hay["EventID"], errors="coerce")
    except Exception:
        pass

    df_conn = df_hay[df_hay["EventID"].isin(CONNECTION_EIDS | OUTGOING_EIDS)].copy()

    if df_conn.empty:
        print(yellow("[!] No connection events found in Hayabusa output."))
        return

    rows = []
    for _, row in df_conn.iterrows():
        details = (str(row.get("Details", "") or "") + " "
                   + str(row.get("ExtraFieldInfo", "") or ""))

        ip_match   = _re_ip.search(details)
        user_match = _re_user.search(details)

        src_ip = ip_match.group(1).strip()   if ip_match   else ""
        user   = user_match.group(1).strip() if user_match else ""

        if not src_ip or src_ip in ("-", "::1", "127.0.0.1", "LOCAL", "0.0.0.0"):
            continue

        eid = int(row.get("EventID", 0))
        connection_way = "INCOMING_CONNECTION" if eid in CONNECTION_EIDS else "OUTGOING_CONNECTION"
        rows.append({
            "computer_name":   computer_name,
            "connection_date": str(row.get("Timestamp", "")),
            "user":            user,
            "src_ip":          src_ip,
            "source_file":     f"hayabusa/{row.get('Channel', '')} EID:{eid}",
            "connection_way":  connection_way,
        })

    if not rows:
        print(yellow("[!] No connections with source IP found in Hayabusa output."))
        return

    df_out = pd.DataFrame(rows, columns=["computer_name", "connection_date", "user", "src_ip", "source_file", "connection_way"])
    df_out = df_out.drop_duplicates(subset=["computer_name", "connection_date", "user", "src_ip", "connection_way"])
    df_out.to_csv(output_file, index=False)
    print(green(f"[+] {len(df_out)} connection(s) written to {output_file}"))

    enrich_thread = threading.Thread(
        target=_enrich_connections_background,
        args=(output_file,),
        daemon=False,   # see comment on the "ip-enrichment" thread above
        name="ip-enrichment-win",
    )
    enrich_thread.start()
    print(yellow("[!] IP enrichment started in background (asn, country, ip_type, tor_exit)..."))


## This 3 functions are meant to detect VeraCrypt Container

def has_no_signature(file_path):
    try:
        f = magic.Magic()
        file_type = f.from_file(file_path)
        return file_type in ["data", "binary data", "application/octet-stream"]
    except Exception as e:
        print(f"Erreur lors de la détection de la signature : {e}")
        return False  # Par défaut, on considère qu'il a une signature en cas d'erreur


def is_size_divisible_by_512(file_path):
    file_size = os.path.getsize(file_path)
    return file_size % 512 == 0

def calculate_entropy(data):
    if not data:
        return 0
    frequency = Counter(data)
    data_length = len(data)
    entropy_value = -sum((count / data_length) * math.log2(count / data_length) for count in frequency.values())
    return entropy_value

def extract_printable_strings(file_path):
    words_list = []  # Liste pour garder l'ordre des mots
    try:
        with open(file_path, 'rb') as f:
            byte_data = f.read()

            current_string = []
            for byte in byte_data:
                char = chr(byte)
                if char in string.printable and char not in string.whitespace:
                    current_string.append(char)
                else:
                    if current_string:
                        words_list.append(''.join(current_string))
                    current_string = []
            if current_string:
                words_list.append(''.join(current_string))

        # Découper les chaînes en mots et les retourner dans l'ordre d'apparition
        return [word for word in ' '.join(words_list).split()]

    except Exception as e:
        print(f"Erreur lors de l'extraction des chaînes du fichier {file_path}: {e}")
        return []

def find_btc_mnemo_in_files(file_path, bip39_words, min_matches=10):
    try:
        # Extraire les mots imprimables dans l'ordre
        printable_words = extract_printable_strings(file_path)

        # Nettoyer les mots pour ne garder que des caractères alphabétiques
        cleaned_printable_words = set()
        for word in printable_words:
            cleaned_word = re.sub(r"[^a-z]", "", word.lower())  # Nettoyage de chaque mot
            if len(cleaned_word) > 2:
                cleaned_printable_words.add(cleaned_word)

        # Intersection avec le dictionnaire BIP39
        matches = cleaned_printable_words.intersection(bip39_words)
        #print(f"{matches} dans {file_path}")

        # Vérifier si le nombre de correspondances atteint le seuil
        if len(matches) >= min_matches:
            #print(f"{file_path} sera analysé pour la seed")
            return True
        return False
    except Exception as e:
        print(f"[-] Error processing {file_path}: {e}")
        return False


def find_btc_seed_in_file(file_path, bip39_words):
    try:
        printable_words = extract_printable_strings(file_path)

        # Liste pour stocker les mots trouvés dans la seed
        found_words = []
        jokers = 0  # Compteur de joker (mots non BIP39)
        max_jokers = 0

        # Parcours des mots imprimables extraits, respectant l'ordre
        for word in printable_words:
            word = word.lower()
            if len(word) > 2 and re.fullmatch(r"[a-z]+", word):
                #print(f"Traitement du mot : {word}")
                if word in bip39_words:
                    found_words.append(word)
                    #jokers = 0  # Réinitialiser le compteur de joker
                #elif jokers < max_jokers:
                    #jokers += 1  # Ignorer les mots non valides mais dans la limite de jokers
                else:
                    found_words = []  # Réinitialiser si trop de jokers
                    break
                    #jokers = 0

                # Vérifier si la longueur de found_words atteint le nombre minimal
                if len(found_words) in {12, 15, 18, 24}:
                #if 11 <= len(found_words) <= 24:
                    #print(f"Seed potentielle trouvée : {found_words}")
                    return " ".join(found_words)

        return False
    except Exception as e:
        print(f"[-] Error: {e}")
        return False

def analyze_yara(computer_name, file_path, rule):
    if os.path.exists('/usr/bin/yara'):
        yara_rule = os.path.join(script_path, rule)
        if not os.path.exists(yara_rule):
            print(f"Yara rule {yara_rule} doesn't exist. Script will exit.")
            sys.exit(1)
    else:
        print(red("Yara is not installed on your system. Script will exit"))
        sys.exit(1)

    yara_cmd = f"yara -w -s -r {yara_rule}"
    launch_yara_cmd = f"{yara_cmd} {file_path}"
    results = []
    result_yara_cmd = subprocess.run(launch_yara_cmd, shell=True, capture_output=True, text=True)
    clean_output = result_yara_cmd.stdout.replace(r'\n', '\n')
    lines = clean_output.splitlines()
    match_count = 0

    ## Limit match to 10, more is not necessary and csv file become too huge for nothing
    for line in lines:
        match_info = re.match(r"0x[\da-f]+:\$(\w+): (.+)", line)
        if match_info:
            match_count += 1
            if match_count == 40:
                return results
                break
            if rule == "yara/script_rule.yar":
                tag_type = "potential_malicious_script"
                matched_string = ""
            else:
                tag_type = match_info.group(1)
                matched_string = match_info.group(2)
            entry = {
                "computer_name": computer_name,
                "type": tag_type,
                "match": matched_string,
                "source_file": file_path
            }
            results.append(entry)
    return results

def process_chunk(chunk, computer_name, csv_queue, thread_id):
    local_pbar = tqdm(
        total=len(chunk), desc=f"Thread {thread_id}", position=thread_id, unit="file"
    )
    min_sql_size = 1 * 1024**3 #1Go min
    min_sql_lite_size = 1 * 1024**2 #1Mo min
    try:
        #file_to_analyze_per_chunk = f"thread_{thread_id}_files.txt"
        for file_path in chunk:
            result = {"computer_name": computer_name, "match": "", "source_file": file_path}
            yara_result = []
            #rule = "yara/files_rule.yar"
            yara_rules = ["yara/files_rule.yar", "yara/user_rule.yar", "yara/pwd_rule.yar"]
            extension = Path(file_path).suffix
            filename = Path(file_path).name
            #with open(file_to_analyze_per_chunk, "a") as file:
                #output = f"{file_path}\n"
                #file.write(output)

            # Exclude Linux documentation and source files
            #if "/doc/" in file_path or "/usr/share/" in file_path or "/usr/lib" or "/usr/src/" in file_path:
            if "/doc/" in file_path or "/usr/share/" in file_path or "/usr/lib/" in file_path or "/usr/libexec/" in file_path:
                local_pbar.update(1)
                continue
            elif "/usr/src/" in file_path or "/lib/firmware/" in file_path:
                local_pbar.update(1)
                continue
            elif filename == "docker-compose.yml" or filename == "docker-compose.yaml":
                result.update({"type": "docker-compose_file"})
                csv_queue.put(result)
            elif filename == "Dockerfile":
                result.update({"type": "docker_file"})
                csv_queue.put(result)
            elif "kdb" in extension:
                result.update({"type": "keepass_file"})
                csv_queue.put(result)
            elif "tox" in extension:
                result.update({"type": "qTox_file"})
                csv_queue.put(result)
            elif "ps1" in extension or "py" in extension or "pl" in extension or "sh" in extension:
                rule = "yara/script_rule.yar"
                yara_result = analyze_yara(computer_name, file_path, rule)
                if yara_result:
                    for item in yara_result:
                        csv_queue.put(item)

            elif "ibd" in extension or "frm" in extension:
                parent_dir = Path(file_path).parent
                db_name = parent_dir.name
            
                mysql_data_dir = None
                for ancestor in [parent_dir, parent_dir.parent]:
                    # On cherche un fichier mysql.sock, ibdata1 ou un fichier typique mysql (ex: mysql/user.frm)
                    if (ancestor / "mysql.sock").exists() or (ancestor / "ibdata1").exists():
                        mysql_data_dir = ancestor
                        break
                    # Ou un dossier contenant mysql (ex: /var/lib/mysql/mysql/)
                    if (ancestor / "mysql").is_dir():
                        mysql_data_dir = ancestor
                        break
            
                if mysql_data_dir is None:
                    # Pas de datadir MySQL trouvé dans les ancêtres proches => possible faux positif, ignorer
                    pass
                else:
                    if not result["match"]:
                        result["match"] = []
                    elif not isinstance(result["match"], list):
                        result["match"] = [result["match"]]

                    if db_name not in result["match"]:
                        result["match"].append(db_name)
                    result.update({"type": "database_mysql"})
                    csv_queue.put(result)

            elif "fsm" in extension or "tbl" in extension:
                parent_dir = Path(file_path).parent
                db_name = parent_dir.name
            
                # look in directory before for pg* stuff
                pgdata_dir = None
                for ancestor in [parent_dir, parent_dir.parent]:
                    if (ancestor / "PG_VERSION").exists() or any(d.name.startswith("pg") for d in ancestor.iterdir() if d.is_dir()):
                        pgdata_dir = ancestor
                        break
                if pgdata_dir is None:
                    # if nothing is found, we don't give a shit
                    pass
                else:
                    if not result["match"]:
                        result["match"] = []
                    elif not isinstance(result["match"], list):
                        result["match"] = [result["match"]]
            
                    if db_name not in result["match"]:
                        result["match"].append(db_name)
                    result.update({"type": "database_postgresql"})
                    csv_queue.put(result)
            
            elif extension in {"mdf", "ndf", "ldf"}:
                parent_dir = Path(file_path).parent
                mdf_files = list(parent_dir.glob("*.mdf"))
                ldf_files = list(parent_dir.glob("*.ldf"))
            
                if mdf_files:  # Vérifie qu'il y a bien un .mdf, qui est le cœur de la DB
                    for mdf in mdf_files:
                        db_name = mdf.stem  # Récupère le nom de fichier sans extension (nom de la DB)
                        if not result["match"]:
                            result["match"] = []
                        elif not isinstance(result["match"], list):
                            result["match"] = [result["match"]]
                        if db_name not in result["match"]:
                            result["match"].append(db_name)

            elif "sqlite" in extension:
                if "AppData/Local/Packages" in file_path or "AppData/Roaming/Mozilla/Firefox/Profiles" in file_path:
                    continue
                sql_lite_file_size = os.path.getsize(f"{file_path}")
                if sql_lite_file_size > min_sql_lite_size:
                    result.update({"type": "sqlite_file"})
                    csv_queue.put(result)
            elif "sql" in extension or "psql" in extension:
                sql_file_size = os.path.getsize(f"{file_path}")
                if sql_file_size > min_sql_size:
                    result.update({"type": "database_file"})
                    csv_queue.put(result)
            elif "dmp" in extension:
                result.update({"type": "minidump_file"})
                csv_queue.put(result)
            else:
                for rule in yara_rules:
                    yara_result = analyze_yara(computer_name, file_path, rule)
                    if yara_result:
                        for item in yara_result:
                            csv_queue.put(item)

            local_pbar.update(1)

    except Exception as e:
        print(f"[-] Error in thread {thread_id}: {e}")
    finally:
        local_pbar.close()

def find_files_chunk(mount_path, file_pattern):
    ##Exécute une commande find pour un pattern donné et retourne les fichiers trouvés.
    find_cmd = f"find {mount_path} -type f -name '{file_pattern}'"
    result = subprocess.run(find_cmd, shell=True, capture_output=True, text=True)
    return result.stdout.splitlines()


def get_files_of_interest(mount_path, computer_name, threads_number, platform):
    if automate:
        run_find_crypto = "yes"
        print(yellow("[!] --automate: launching files of interest & crypto research."))
    else:
        run_find_crypto = input("Do you want to launch some files of interest & crypto stuff research? It will be quite long? (yes/no): ").strip().lower()
    if run_find_crypto != "yes":
        return
    if platform == "Linux":
        output_file = f"{script_path}/{result_folder}/linux_files_of_interest.csv"
    elif platform == "Windows":
        output_file = f"{script_path}/{result_folder}/windows_files_of_interest.csv"
    elif platform == "macOS":
        output_file = f"{script_path}/{result_folder}/mac_files_of_interest.csv"
    elif platform == "Unknown":
        output_file = f"{script_path}/{result_folder}/files_of_interest.csv"


    files_to_search = ['wallet.*', '*.wallet', "*.kdbx", '*.tox', 'docker-compose.yml', "Dockerfile"]
    file_types_to_search = ["*.txt", "*.exe", "*.exe_", "*.sql", "*.ibd", "*.mdb", "*.psql", "*.pgsql", "*.frm",
                            "*.tbl", "*.mdf", "*.ndf", "*.ldf", "*.bson", "*.json", "*.dat", "*.db", "*.sqlite",
                            "*.dmp", "pagefile.sys", "*.sh", "*.ps1", "*.py", "*.pl", "*.asc", "*.pgp", "*.gpg", "*.conf", "*.cnf"]

    num_threads = threads_number
    files_found = []

    # Lancer la recherche en parallèle
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = {executor.submit(find_files_chunk, mount_path, pattern): pattern for pattern in files_to_search + file_types_to_search}
        for future in as_completed(futures):
            try:
                result = future.result()
                for path in result:
                    try:
                        #print(path.encode('utf-8', errors='replace').decode())  # Affichage propre
                        files_found.append(path)
                    except Exception as e:
                        print(f"Error appending path: {e}")
            except Exception as e:
                print(f"Error in thread: {e}")
        # Ajouter les fichiers sans extension en parallèle
        # "! -name '*.*'" wrongly treats a dotfile's leading dot as an
        # extension (e.g. ".bash_history", ".netrc", ".git-credentials" all
        # contain a '.' so they were silently excluded here) -- the regex
        # below only counts a '.' that is NOT the first character of the
        # basename, so genuinely extensionless hidden files are still caught.
        find_cmd_no_extension = f"find {mount_path} -type f -regextype posix-extended ! -iregex '.*/[^/]+\\.[^/.]+$'"
        try:
            result_no_extension = subprocess.run(
                find_cmd_no_extension,
                shell=True,
                capture_output=True,
                text=True,
                errors='replace'  # uniquement valide pour open(), pas ici
            )
            for path in result_no_extension.stdout.splitlines():
                try:
                    files_found.append(path)
                except Exception as e:
                    print(f"Error appending no-extension path: {e}")
        except Exception as e:
            print(f"Error executing find command: {e}")

        # Split files into chunks for multithreading
        chunk_size = len(files_found) // num_threads + 1
        print(f"There are {len(files_found)} to analyze")
        file_chunks = [files_found[i:i + chunk_size] for i in range(0, len(files_found), chunk_size)]

        csv_queue = Queue()

    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = [
            executor.submit(process_chunk, chunk, computer_name, csv_queue, thread_id)
            for thread_id, chunk in enumerate(file_chunks)
        ]

    print("[+] Writing results to CSV...")
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['computer_name', 'type', 'match', 'source_file'])
        writer.writeheader()
        while not csv_queue.empty():
            entry = csv_queue.get()
            writer.writerow(entry)
        # Detect VeraCrypt container; File has to be larger than 1GB, without signature and a large entropy
        print("Looking now for Veracrypt container on the FileSystem...")
        min_size = 1 * 1024**3 #1Go min
        find_vc_cmd = f"find {mount_path} -type f -size +{min_size // 1024}k"
        result = subprocess.run(find_vc_cmd, shell=True, capture_output=True, text=True)
        large_files = result.stdout.splitlines()
        if large_files != "":
            for file_path in large_files:
                #print(f"Testing signature of {file_path}")
                #To avoid the pagefile false positive
                if ".sys" in file_path:
                    continue
                if has_no_signature(file_path) and is_size_divisible_by_512(file_path):
                    #print(f"Calculing entropy for {file_path}")
                    file_entropy = calculate_entropy(file_path)
                    #print(f"entropy of {file_path} is : {file_entropy}")
                    if file_entropy > 4.1:
                        writer.writerow({"computer_name": computer_name, "type": "potential_veracrypt_container", "match": "", "source_file": file_path})
    # Optional: Remove duplicates
    print("[+] Removing duplicates and false positives in CSV...")
    try:
        df = pd.read_csv(output_file)

        # Supprimer les doublons basés uniquement sur la colonne "match" (pour les valeurs non vides)
        df_non_empty_match = df[~df['match'].isna() & (df['match'] != "")].drop_duplicates(subset=['match'])

        # Conserver les entrées où "match" est vide
        df_empty_match = df[df['match'].isna() | (df['match'] == "")]

        # Fusionner les résultats
        df_unique = pd.concat([df_empty_match, df_non_empty_match])

        # Supprimer les doublons globaux en prenant en compte toutes les colonnes
        df_unique = df_unique.drop_duplicates()

        #erase all emails from Linux binary files
        df_unique = df_unique[~((df_unique['type'] == 'email_addr') | (df_unique['type'] == 'potential_creds') & (df_unique['source_file'].str.contains('/usr/bin/')| df_unique['source_file'].str.contains('/sbin/') ))]
        #erase all false positives from Docker dir
        df_unique = df_unique[~((df_unique['source_file'].str.contains('/docker')& df_unique['source_file'].str.contains('/sha256') ))]
        # erase false positives from password_json
        df_unique = df_unique[~((df_unique['type'] == 'password_json') & (df_unique['source_file'].str.contains('/Mozilla/') | (df_unique['source_file'].str.contains('/example'))))]
        df_unique = df_unique[~((df_unique['type'] == 'json_password2') & (df_unique['source_file'].str.contains('/Mozilla/') | (df_unique['source_file'].str.contains('/example'))))]


        # export to csv
        df_unique.to_csv(output_file, index=False)
        print(green(f"{df_unique.shape[0]} unique rows written to {output_file}"))
    except Exception as e:
        print(f"Error deduplicating CSV: {e}")
    ##Finally, launch crypto research
    crypto_search(computer_name, mount_path, threads_number)

def find_potential_db_leaks(computer_name, mount_path):
    print(yellow(f"[!] Looking for potential DB Leaks"))

    email_pattern = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
    #phone_pattern = re.compile(r"(?:\+33|0)[1-9](?:[\s.-]?\d{2}){4}")
    phone_pattern = re.compile(r"^(?:\+33|0)[1-9](?:[\s.\-]?\d{2}){4}$")
    separators = [",", ";", "|", "-"]

    existing_csv = glob.glob(os.path.join(result_folder, "*files_of_interest.csv"))
    counter = 0
    output_csv = existing_csv[0] if existing_csv else os.path.join(result_folder, "files_of_interest.csv")
    file_exists = os.path.exists(output_csv)

    with open(output_csv, "a", newline="", encoding="utf-8") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=["computer_name", "type", "match", "source_file"])
        if not file_exists:
            writer.writeheader()

        for dirpath, _, filenames in os.walk(mount_path):
            for filename in filenames:
                if not filename.lower().endswith((".txt", ".csv")):
                    continue
                file_path = os.path.join(dirpath, filename)
                try:
                    if os.path.getsize(file_path) < 1024:
                        continue
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        col_counter = {sep: Counter() for sep in separators}
                        non_empty_lines = 0
                        match_found = None
                        sample_lines = []
                        for i, line in enumerate(f):
                            line = line.strip()
                            if not line:
                                continue
                            non_empty_lines += 1
                            if non_empty_lines <= 200:
                                for sep in separators:
                                    col_counter[sep][len(line.split(sep))] += 1
                            if non_empty_lines <= 1000:
                                sample_lines.append(line)
                            if non_empty_lines >= 1000:
                                break
                        if non_empty_lines < 100:
                            continue

                        sep_found = None
                        for sep, counts in col_counter.items():
                            if not counts:
                                continue
                            most_common = counts.most_common(1)[0]
                            if most_common[0] >= 2 and most_common[1] >= 100:
                                sep_found = sep
                                break
                        if not sep_found:
                            continue

                        joined_sample = "\n".join(sample_lines)
                        email_match = email_pattern.search(joined_sample)
                        phone_match = phone_pattern.search(joined_sample)
                        match = None
                        if email_match:
                            match = email_match.group(0)
                        elif phone_match:
                            match = phone_match.group(0)

                        if match:
                            writer.writerow({
                                "computer_name": computer_name,
                                "type": "potential_db_leak",
                                "match": match,
                                "source_file": file_path
                            })
                            counter += 1
                except Exception:
                    continue


    if counter > 1:
        print(green(f"[+] {counter} rows added to {output_csv}"))
    else:
        print(yellow("[-] No DB Leaks found."))

def validate_litecoin_legacy(address):
    try:
        # Vérifier si l'adresse contient uniquement des caractères valides en Base58
        if not re.match(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$', address):
            return False
        decoded = base58.b58decode(address)
        if len(decoded) != 25:
            return False

        # Préfixes P2PKH Litecoin legacy : 0x30 (48 decimal), souvent représenté par 'L' ou 'M'
        prefix = decoded[0]
        if prefix != 0x30:
            return False

        data = decoded[:-4]
        given_checksum = decoded[-4:]
        recalculated_checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]

        if given_checksum == recalculated_checksum:
            return True

    except Exception:
        return False



def validate_btc_address(address):
    try:
        # Vérifier si l'adresse contient uniquement des caractères valides en Base58
        if not re.match(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$', address):
            return False

        # Décoder l'adresse Bitcoin en Base58Check
        decoded = base58.b58decode(address)

        # Vérifier que la longueur est correcte (25 octets)
        if len(decoded) != 25:
            #print(f"Address {address} has incorrect length")
            return False

        # Extraire les 4 derniers octets comme checksum
        given_checksum = decoded[-4:]

        # Extraire les 21 premiers octets (préfixe + hachage public)
        data = decoded[:-4]

        # Recalculer le checksum : double SHA-256
        recalculated_checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]

        # Comparer les checksums
        if given_checksum == recalculated_checksum:
            return True
        else:
            return False

    except Exception as e:
        print(f"Error: {e}")
        return False

def validate_bitcoin_p2sh(address):
    try:
        # Vérifier si l'adresse contient uniquement des caractères valides en Base58
        if not re.match(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$', address):
            return False

        decoded = base58.b58decode(address)
        if len(decoded) != 25:
            return False

        prefix = decoded[0]
        if prefix != 0x05:
            return False

        given_checksum = decoded[-4:]
        data = decoded[:-4]
        recalculated_checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]

        if given_checksum == recalculated_checksum:
            return True

    except Exception:
        return False

def validate_bech32_address(address):
    try:
        # Decode the Bech32 address
        hrp, data = bech32_decode(address)
        if not data:
            return False

        # Check if the Human-Readable Part is valid (mainnet: "bc", testnet: "tb")
        if hrp not in ["bc", "tb"]:
            return False

        # Convert the data to 5-bit groups for SegWit validation
        decoded = convertbits(data[1:], 5, 8, False)
        if decoded is None or len(decoded) < 2 or len(decoded) > 40:
            return False

        # If everything is valid, return True
        return True
    except Exception as e:
        print(f"Validation error: {e}")
        return False

def validate_ethereum_address(eth_address):
    """
    EIP-55 checksum validation. An address written all-lowercase or
    all-uppercase carries no checksum (valid by convention, nothing to
    check); a mixed-case address must match the EIP-55 checksum exactly,
    or it's not a real address (typo/fabricated).
    """
    try:
        if not re.match(r'^0x[a-fA-F0-9]{40}$', eth_address):
            return False

        hex_part = eth_address[2:]

        # No casing was applied at all -> no checksum to verify, valid by convention
        if hex_part == hex_part.lower() or hex_part == hex_part.upper():
            return True

        # Hash Keccak-256 de l'adresse en minuscules
        keccak_hash = sha3.keccak_256()
        keccak_hash.update(hex_part.lower().encode('utf-8'))
        hash_keccak = keccak_hash.hexdigest()

        # Applique la règle de la checksum EIP-55
        checksum_address = "0x"
        for i, char in enumerate(hex_part.lower()):
            if char.isdigit():
                checksum_address += char
            else:
                checksum_address += char.upper() if int(hash_keccak[i], 16) >= 8 else char.lower()

        return checksum_address == eth_address
    except Exception:
        return False

def validate_dogecoin_legacy(address):
    """Dogecoin P2PKH ('D...'): Base58Check, version byte 0x1E, same structure as BTC/LTC."""
    try:
        if not re.match(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$', address):
            return False
        decoded = base58.b58decode(address)
        if len(decoded) != 25:
            return False
        if decoded[0] != 0x1E:
            return False
        data = decoded[:-4]
        given_checksum = decoded[-4:]
        recalculated_checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
        return given_checksum == recalculated_checksum
    except Exception:
        return False

def validate_dogecoin_multisig(address):
    """Dogecoin P2SH ('A...'/'9...'): Base58Check, version byte 0x16, same structure as BTC/LTC."""
    try:
        if not re.match(r'^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$', address):
            return False
        decoded = base58.b58decode(address)
        if len(decoded) != 25:
            return False
        if decoded[0] != 0x16:
            return False
        data = decoded[:-4]
        given_checksum = decoded[-4:]
        recalculated_checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
        return given_checksum == recalculated_checksum
    except Exception:
        return False

# Ed25519 curve constants (RFC 8032) for structural Solana address/signature validation.
_ED25519_P = 2**255 - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_L = 2**252 + 27742317777372353535851937790883648493  # base point order

def _ed25519_modp_sqrt(a):
    """Square root of a mod p (p % 8 == 5), or None if a is not a quadratic residue."""
    if a % _ED25519_P == 0:
        return 0
    candidate = pow(a, (_ED25519_P + 3) // 8, _ED25519_P)
    if (candidate * candidate) % _ED25519_P == a % _ED25519_P:
        return candidate
    sqrt_m1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
    candidate2 = (candidate * sqrt_m1) % _ED25519_P
    if (candidate2 * candidate2) % _ED25519_P == a % _ED25519_P:
        return candidate2
    return None

def is_valid_ed25519_point(raw32: bytes) -> bool:
    """
    True if raw32 (32 bytes) decompresses to a real point on the Ed25519
    curve (RFC 8032), i.e. is structurally a valid Ed25519 public key —
    NOT every 43-44 char base58 string of the right length is: unlike BTC/
    LTC (Base58Check with an explicit 4-byte checksum), a Solana address
    has no embedded checksum, it's the raw encoded public key itself, so
    the only way to check it cryptographically is to verify it's actually
    a point on the curve rather than arbitrary bytes.
    """
    if len(raw32) != 32:
        return False
    y = int.from_bytes(raw32, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    if y >= _ED25519_P:
        return False
    y2 = (y * y) % _ED25519_P
    numerator = (y2 - 1) % _ED25519_P
    denominator = (_ED25519_D * y2 + 1) % _ED25519_P
    if denominator == 0:
        return False
    x2 = (numerator * pow(denominator, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    x = _ed25519_modp_sqrt(x2)
    if x is None:
        return False
    if x == 0 and sign == 1:
        return False
    return True

def _looks_like_random_base58(s, max_run=5, min_distinct=10):
    """
    Reject degenerate strings (long runs of the same character, or very few
    distinct characters overall) before doing any curve math. A Solana
    address/signature has no checksum, so curve validation alone lets
    through ~50% of arbitrary 32/64-byte blobs — in practice most of those
    false positives come from non-crypto binary/XML noise (padding, icon
    resources, GUIDs...) that happens to be long runs of a base58-valid
    character (e.g. "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACamJX"), which a
    genuine random 32/64-byte key encoded in base58 essentially never is.
    """
    if not s:
        return False
    run = 1
    for i in range(1, len(s)):
        if s[i] == s[i - 1]:
            run += 1
            if run > max_run:
                return False
        else:
            run = 1
    return len(set(s)) >= min_distinct

def validate_solana_address(address):
    """Solana address = raw base58-encoded Ed25519 public key (32 bytes, no checksum)."""
    try:
        if not _looks_like_random_base58(address):
            return False
        decoded = base58.b58decode(address)
        return is_valid_ed25519_point(decoded)
    except Exception:
        return False

def validate_solana_txid(signature):
    """
    Solana transaction signature = raw base58-encoded Ed25519 signature
    (64 bytes: R || S). Checks R is a valid curve point and S is properly
    reduced (0 <= S < L, the group order) — the same structural checks a
    real Ed25519 verifier does before even looking at the signed message.
    """
    try:
        if not _looks_like_random_base58(signature):
            return False
        decoded = base58.b58decode(signature)
        if len(decoded) != 64:
            return False
        r, s = decoded[:32], decoded[32:]
        if not is_valid_ed25519_point(r):
            return False
        s_int = int.from_bytes(s, "little")
        return 0 <= s_int < _ED25519_L
    except Exception:
        return False

def has_internet_connection():
    """
    Verify if the machine has internet access or not
    """
    try:
        response = requests.get("https://www.google.com", timeout=5)
        if response.status_code == 200:
            return True
    except Exception:
        return False

def validate_btc_transaction(txid):
    try:
        url = f"https://mempool.space/api/tx/{txid}"
        response = requests.get(url, timeout=2)
        if response.status_code == 200:
                return True
        else:
            #print(f"{txid} is not valid")
            return False
    except Exception:
        return False


def process_crypto_chunk(chunk, computer_name, files_to_search, bip39_words, csv_queue, thread_id):
    local_pbar = tqdm(
        total=len(chunk), desc=f"Thread {thread_id}", position=thread_id, unit="file"
    )
    rule = "yara/crypto_rule.yar"
    max_file_size = 5 * 1024 * 1024 * 1024  # Limit analysis to 5Go

    try:
        for file_path in chunk:
            try:
                results = []
                file_name = file_path.split("/")[-1]

                # Exclude certain paths
                if "/usr/" in file_path or "/doc/" in file_path or "/snap/" in file_path or "/proc" in file_path or "/sys/" in file_path:
                    continue
                if os.path.getsize(file_path) > max_file_size:
                    continue
                # Check if the file matches one of the wallet names
                if file_name in files_to_search:
                    result = {"computer_name": computer_name, "type": "potential_wallet", "match": "", "source_file": file_path}
                    results.append(result)

                # Analyze Yara rule for the file
                entries = analyze_yara(computer_name, file_path, rule)
                if entries:
                    for entry in entries:
                        result = {
                            "computer_name": entry["computer_name"],
                            "type": entry["type"],
                            "match": entry["match"],
                            "source_file": entry["source_file"]
                        }
                        results.append(result)

                # Write results to the queue
                for res in results:
                    csv_queue.put(res)

            except Exception as e:
                print(red(f"[-] Error processing '{file_path}' in thread {thread_id}: {e}"))
            finally:
                local_pbar.update(1)

    except Exception as e:
        print(red(f"[-] Error in thread {thread_id}: {e}"))
    finally:
        local_pbar.close()



def crypto_search(computer_name, mount_path, threads_number):
    print(yellow(f"[!] Looking now for crypto elements"))
    output_file = f"{script_path}/{result_folder}/crypto.csv"
    files_to_search = [
        "wallet.dat", "electrum.dat", "default_wallet", "keystore", "wallet.json", "seed.seco",
        "UTC--", "blockchain_wallet", "keyfile", "bitcoincash.dat", "monero-wallet.dat"
    ]
    ## ici, ça passe au scan yara "crypto"
    file_types_to_search = ["*.txt", "*.csv", "*.exe", "*.exe_", "*.sql", "*.ibd", "*.mdb", "*.psql", "*.pgsql" "*.bson", "*.json", "*.dat", "*.db", "*.sqlite", "*.dmp", "pagefile.sys"]
    csv_columns = ['computer_name', 'type', 'match', 'source_file']
    mnemo = Mnemonic("english")
    bip39_words = set(mnemo.wordlist)  # Set des 2048 mots BIP39
    num_threads = threads_number

    # Collect all files
    files_found = []
    for file_type in files_to_search + file_types_to_search:
        find_cmd = f"find {mount_path} -type f -name '{file_type}'"
        try:
            result_find = subprocess.run(find_cmd, shell=True, capture_output=True, text=True, errors='replace')
            for path in result_find.stdout.splitlines():
                try:
                    files_found.append(path)
                except Exception as e:
                    print(f"Error appending no-extension path: {e}")
        except Exception as e:
            print(f"Error executing find command: {e}")
    
    ## Collect files without extension
    # (dotfile-aware: a leading '.' alone doesn't count as an extension,
    # see the same fix in get_files_of_interest())
    find_cmd_no_extension = f"find {mount_path} -type f -regextype posix-extended ! -iregex '.*/[^/]+\\.[^/.]+$'"
    try:
        result_no_extension = subprocess.run(find_cmd_no_extension, shell=True, capture_output=True, text=True, errors='replace')
        for path in result_no_extension.stdout.splitlines():
            try:
                files_found.append(path)
            except Exception as e:
                print(f"Error appending no-extension path: {e}")
    except Exception as e:
        print(f"Error executing find command: {e}")

    # Split files into chunks for multithreading
    chunk_size = len(files_found) // num_threads + 1
    file_chunks = [files_found[i:i + chunk_size] for i in range(0, len(files_found), chunk_size)]

    # Thread-safe queue to collect CSV results
    csv_queue = Queue()

    # Progress bars for each thread
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = [
            executor.submit(process_crypto_chunk, chunk, computer_name, files_to_search, bip39_words, csv_queue, thread_id)
            for thread_id, chunk in enumerate(file_chunks)
        ]
        for future in futures:
            try:
                future.result()  # Wait for all threads to finish
            except Exception as e:
                print(red(f"Thread encoutered an error: {e}"))

    # Écrire les résultats dans le fichier CSV
    # Outbound internet (mempool.space bitcoin_txid lookup) is opt-in via --online —
    # avoids silently phoning out to a third party during an offline/air-gapped triage.
    if online:
        internet_access = has_internet_connection()
    else:
        internet_access = False
        print(yellow("[!] --online not set: skipping internet-based bitcoin_txid verification"))
    print(internet_access)
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        while not csv_queue.empty():
            writer.writerow(csv_queue.get())

    print(f"[+] Cleaning {output_file}...")
    try:
        df = pd.read_csv(output_file)
        df_unique = df.drop_duplicates().copy()
        #df_unique.to_csv(output_file, index=False)
        if df_unique.shape[0] > 0:
            print(f"Verifying crypto elements...")
            df_unique['verified'] = 'unknown'
            for index, row in df_unique.iterrows():
                if row['type'] == 'litecoin_legacy':
                    is_valid = validate_litecoin_legacy(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'bitcoin_legacy':
                    is_valid = validate_btc_address(row['match'])
                    #print(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'bitcoin_bech32':
                    is_valid = validate_bech32_address(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'bitcoin_p2sh':
                    is_valid = validate_bitcoin_p2sh(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'ethereum_address':
                    is_valid = validate_ethereum_address(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'dogecoin_legacy':
                    is_valid = validate_dogecoin_legacy(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'dogecoin_multisig':
                    is_valid = validate_dogecoin_multisig(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'solana_address':
                    is_valid = validate_solana_address(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'solana_txid':
                    is_valid = validate_solana_txid(row['match'])
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'
                if row['type'] == 'bitcoin_txid' and internet_access is True:
                    txid = row['match']
                    is_valid = validate_btc_transaction(txid)
                    df_unique.at[index, 'verified'] = 'true' if is_valid else 'false'

            # Filtrer les lignes où 'verified' est 'false'
            df_unique = df_unique[df_unique['verified'] != 'false']

            # Tor's cached consensus/descriptor files list metadata for the
            # ~6-7k relays of the whole Tor network, not just this machine —
            # some relay operators publish a real donation BTC/crypto address
            # in their public ContactInfo field (a documented, common practice,
            # see the ContactInfo-Information-Sharing-Specification's "btc"
            # field). Those addresses are genuinely checksum-valid (not a
            # validator false positive) but belong to random relay operators
            # worldwide, not to this machine's owner — exclude them as noise.
            tor_cache_files = r'cached-microdesc-consensus|cached-microdescs|cached-consensus|cached-descriptors|cached-certs'
            df_unique = df_unique[~df_unique['source_file'].str.contains(tor_cache_files, na=False, regex=True)]

            print(green(f"{df_unique.shape[0]} unique rows written to {output_file}"))
            df_unique.to_csv(output_file, index=False)
        else:
            print(yellow(f"{output_file} should be empty"))
    except Exception as e:
        print(f"Error deduplicating CSV: {e}")


def get_instant_messaging(computer_name, mount_path, dpapi_masterkey_file=None):
    print(yellow(f"[!] Looking now for Instant Messaging elements"))
    output_file = os.path.join(script_path, result_folder, "instant_messaging.csv")
    csv_columns = ['computer_name', 'im_app', 'im_account', 'im_password', 'file_path']

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()
        counter = 0
        _telegram_dumped = set()
        _discord_dumped = set()
        _signal_dumped = set()

        def _discord_json_to_csv(dump_dir: str):
            """Convert discord_decrypt.py JSON dump into discord_messages.csv."""
            msg_file = os.path.join(script_path, result_folder, "discord_messages.csv")
            msg_cols = ['computer_name', 'channel_id', 'message_to', 'message_to_id',
                        'message_from', 'message_from_id', 'timestamp', 'content', 'attachments']
            rows = []
            try:
                for fname in os.listdir(dump_dir):
                    if not fname.endswith('.json') or not fname.startswith('dm_'):
                        continue
                    # dm_<username>_<channel_id>.json
                    stem = fname[3:-5]        # strip "dm_" and ".json"
                    parts = stem.rsplit('_', 1)
                    partner  = parts[0] if len(parts) == 2 else stem
                    chan_id  = parts[1] if len(parts) == 2 else ''
                    try:
                        with open(os.path.join(dump_dir, fname), encoding='utf-8', errors='ignore') as f:
                            messages = json.load(f)
                        if not isinstance(messages, list):
                            continue
                        for msg in messages:
                            content = msg.get('content', '') or ''
                            if not content and not msg.get('attachments'):
                                continue  # skip empty/call events
                            author = msg.get('author', {})
                            msg_from = (author.get('global_name') or
                                        author.get('username') or
                                        author.get('id', ''))
                            msg_from_id = author.get('id', '')
                            ts = msg.get('timestamp', '')
                            attach_parts = []
                            for a in msg.get('attachments', []):
                                attach_parts.append(
                                    a.get('filename', '') + '|' + a.get('url', '')
                                )
                            rows.append({
                                'computer_name':  computer_name,
                                'channel_id':     chan_id,
                                'message_to':     partner,
                                'message_to_id':  '',
                                'message_from':   msg_from,
                                'message_from_id': msg_from_id,
                                'timestamp':      ts,
                                'content':        content,
                                'attachments':    '; '.join(attach_parts),
                            })
                    except Exception:
                        pass
            except Exception:
                pass
            if rows:
                file_exists = os.path.isfile(msg_file)
                with open(msg_file, 'a', newline='', encoding='utf-8') as f:
                    writer = csv.DictWriter(f, fieldnames=msg_cols)
                    if not file_exists:
                        writer.writeheader()
                    writer.writerows(rows)
                print(green(f"[+] {len(rows)} Discord message(s) written to {msg_file}"))
            else:
                print(yellow("[!] Discord dump: no messages to convert to CSV"))

        def _scan_discord_browser_cache():
            """
            Scan browser caches (Edge, Chrome, Firefox, Opera) for Discord API
            message responses cached as gzip blobs in Chromium block-cache data files.
            Appends found messages to discord_messages.csv.
            """
            import zlib, mmap as _mmap, json as _json
            GZ_SIG = b'\x1f\x8b'
            MSG_COLS = ['computer_name', 'channel_id', 'message_to', 'message_to_id',
                        'message_from', 'message_from_id', 'timestamp', 'content', 'attachments']

            # Browser Cache_Data dirs — relative to a Windows user profile
            BROWSER_CACHE_RELPATHS = [
                os.path.join("AppData", "Local", "Microsoft", "Edge",
                             "User Data", "Default", "Cache", "Cache_Data"),
                os.path.join("AppData", "Local", "Google", "Chrome",
                             "User Data", "Default", "Cache", "Cache_Data"),
                os.path.join("AppData", "Local", "Google", "Chrome",
                             "User", "Default", "Cache", "Cache_Data"),
                os.path.join("AppData", "Local", "Opera Software",
                             "Opera GX Stable", "Default", "Cache", "Cache_Data"),
                os.path.join("AppData", "Local", "Opera Software",
                             "Opera Stable", "Default", "Cache", "Cache_Data"),
                os.path.join("AppData", "Roaming", "Mozilla", "Firefox",
                             "Profiles"),  # Firefox: special handling below
            ]
            # Data files in Chromium block cache that hold HTTP response bodies
            DATA_FILES = ["data_2", "data_3"]

            msg_file = os.path.join(script_path, result_folder, "discord_messages.csv")
            rows = []
            seen = set()  # (channel_id, msg_id) dedup

            # Find user profile roots
            users_root = os.path.join(mount_path, "Users")
            if not os.path.isdir(users_root):
                return
            user_dirs = [os.path.join(users_root, u)
                         for u in os.listdir(users_root)
                         if os.path.isdir(os.path.join(users_root, u))
                         and u.lower() not in ('public', 'default', 'default user', 'all users')]

            cache_dirs_to_scan = []
            for user_dir in user_dirs:
                for rel in BROWSER_CACHE_RELPATHS:
                    full = os.path.join(user_dir, rel)
                    if rel.endswith("Profiles"):
                        # Firefox: each profile has a cache2/entries dir
                        if os.path.isdir(full):
                            for prof in os.listdir(full):
                                e = os.path.join(full, prof, "cache2", "entries")
                                if os.path.isdir(e):
                                    cache_dirs_to_scan.append(('firefox', e))
                    elif os.path.isdir(full):
                        cache_dirs_to_scan.append(('chromium', full))

            def _parse_msg(msg):
                if not isinstance(msg, dict) or 'channel_id' not in msg:
                    return None
                content = msg.get('content', '') or ''
                attachments = msg.get('attachments', []) or []
                if not content and not attachments:
                    return None  # skip empty/call events
                author      = msg.get('author', {}) or {}
                msg_from    = (author.get('global_name') or
                               author.get('username') or
                               author.get('id', ''))
                msg_from_id = author.get('id', '')
                attach_parts = [
                    (a.get('filename', '') + '|' + a.get('url', ''))
                    for a in attachments if isinstance(a, dict)
                ]
                return {
                    'computer_name':   computer_name,
                    'channel_id':      msg.get('channel_id', ''),
                    'message_to':      '',   # channel name not available from cache
                    'message_to_id':   '',
                    'message_from':    msg_from,
                    'message_from_id': msg_from_id,
                    'timestamp':       msg.get('timestamp', ''),
                    'content':         content,
                    'attachments':     '; '.join(attach_parts),
                }

            for kind, cache_dir in cache_dirs_to_scan:
                if kind == 'chromium':
                    for data_fname in DATA_FILES:
                        fpath = os.path.join(cache_dir, data_fname)
                        if not os.path.isfile(fpath):
                            continue
                        try:
                            with open(fpath, 'rb') as _f:
                                with _mmap.mmap(_f.fileno(), 0, access=_mmap.ACCESS_READ) as mm:
                                    pos = 0
                                    while True:
                                        idx = mm.find(GZ_SIG, pos)
                                        if idx == -1:
                                            break
                                        pos = idx + 2
                                        chunk = bytes(mm[idx:min(len(mm), idx + 131072)])
                                        try:
                                            dec = zlib.decompress(chunk, 16 + 15)
                                        except Exception:
                                            continue
                                        if b'"channel_id"' not in dec or b'"author"' not in dec:
                                            continue
                                        start = dec.find(b'[{')
                                        if start == -1:
                                            start = dec.find(b'{')
                                        if start == -1:
                                            continue
                                        try:
                                            arr = _json.loads(dec[start:])
                                        except Exception:
                                            continue
                                        if not isinstance(arr, list):
                                            arr = [arr]
                                        for msg in arr:
                                            mid = msg.get('id', '')
                                            cid = msg.get('channel_id', '')
                                            key = (cid, mid)
                                            if key in seen:
                                                continue
                                            row = _parse_msg(msg)
                                            if row:
                                                seen.add(key)
                                                rows.append(row)
                        except Exception:
                            pass

                elif kind == 'firefox':
                    # Firefox cache2 entries: flat files, each is an HTTP response
                    # (no compression header needed — body may be raw JSON)
                    try:
                        for entry_file in os.listdir(cache_dir):
                            fpath = os.path.join(cache_dir, entry_file)
                            try:
                                raw = open(fpath, 'rb').read()
                                if b'"channel_id"' not in raw or b'"author"' not in raw:
                                    continue
                                start = raw.find(b'[{')
                                if start == -1:
                                    start = raw.find(b'{')
                                if start == -1:
                                    continue
                                arr = _json.loads(raw[start:])
                                if not isinstance(arr, list):
                                    arr = [arr]
                                for msg in arr:
                                    mid = msg.get('id', '')
                                    cid = msg.get('channel_id', '')
                                    key = (cid, mid)
                                    if key in seen:
                                        continue
                                    row = _parse_msg(msg)
                                    if row:
                                        seen.add(key)
                                        rows.append(row)
                            except Exception:
                                pass
                    except Exception:
                        pass

            if rows:
                file_exists = os.path.isfile(msg_file)
                with open(msg_file, 'a', newline='', encoding='utf-8') as _f:
                    _w = csv.DictWriter(_f, fieldnames=MSG_COLS)
                    if not file_exists:
                        _w.writeheader()
                    _w.writerows(rows)
                print(green(f"[+] {len(rows)} Discord message(s) from browser cache → {msg_file}"))
            else:
                print(yellow("[!] No Discord messages found in browser caches"))

            # --- Token scan: browser Local Storage LevelDB ---
            # Discord Web stores its token in localStorage (_https://discord.com\x00\x01token)
            # Edge/Chrome: Local State is in User Data/, LevelDB is in User Data/Default/
            # → pass User Data/ as base_dir, scan Default/Local Storage/leveldb directly
            # Opera: Local State and LevelDB are both in the profile root
            BROWSER_LDB_PATHS = [
                # (base_dir_rel, ldb_subpath, browser_name)
                (os.path.join("AppData", "Local", "Microsoft", "Edge", "User Data"),
                 os.path.join("Default", "Local Storage", "leveldb"), "Edge"),
                (os.path.join("AppData", "Local", "Google", "Chrome", "User Data"),
                 os.path.join("Default", "Local Storage", "leveldb"), "Chrome"),
                (os.path.join("AppData", "Local", "Google", "Chrome", "User"),
                 os.path.join("Default", "Local Storage", "leveldb"), "Chrome"),
                (os.path.join("AppData", "Local", "Opera Software", "Opera GX Stable"),
                 os.path.join("Local Storage", "leveldb"), "Opera GX"),
                (os.path.join("AppData", "Local", "Opera Software", "Opera Stable"),
                 os.path.join("Local Storage", "leveldb"), "Opera"),
            ]
            found_tokens = []  # list of (browser_name, ldb_dir, token)
            try:
                import importlib.util as _ilu_dc
                from pathlib import Path as _DCPath
                _dc_script_path = os.path.join(os.path.dirname(__file__),
                                               "modules", "discord_decrypt.py")
                if os.path.exists(_dc_script_path):
                    _dc_spec = _ilu_dc.spec_from_file_location("discord_decrypt",
                                                                _dc_script_path)
                    _dc_mod = _ilu_dc.module_from_spec(_dc_spec)
                    _dc_spec.loader.exec_module(_dc_mod)
                    for user_dir in user_dirs:
                        for base_rel, ldb_sub, browser_name in BROWSER_LDB_PATHS:
                            base_dir = os.path.join(user_dir, base_rel)
                            ldb_dir  = _DCPath(os.path.join(base_dir, ldb_sub))
                            if not ldb_dir.is_dir():
                                continue
                            try:
                                _tok_results = _dc_mod.scan_ldb_files(
                                    ldb_dir, oscrypt_key=None, require_token_nearby=True)
                                for _tr in (_tok_results or []):
                                    _tok = _tr.get("token", "")
                                    if _tok:
                                        found_tokens.append((browser_name, str(ldb_dir), _tok))
                            except Exception:
                                pass
            except Exception:
                pass
            return found_tokens

        # Scan browser caches for Discord messages + token search in Local Storage
        print(yellow("[!] Scanning browser caches for Discord messages..."))
        _dc_browser_tokens = _scan_discord_browser_cache()

        print(yellow("[!] Searching for Discord token in browser Local Storage..."))
        _dc_script = os.path.join(os.path.dirname(__file__), "modules", "discord_decrypt.py")
        _seen_dc_tokens = set()
        if not _dc_browser_tokens:
            print(yellow("[!] No Discord token found in browser Local Storage"))
        for _bname, _bprofile, _btok in (_dc_browser_tokens or []):
            if _btok in _seen_dc_tokens:
                continue
            _seen_dc_tokens.add(_btok)
            print(green(f"[+] Discord token found in {_bname} localStorage"))
            writer.writerow({
                'computer_name': computer_name,
                'im_app':        f'Discord Web ({_bname})',
                'im_account':    '',
                'im_password':   _btok,
                'file_path':     os.path.join(_bprofile, "Local Storage", "leveldb"),
            })
            counter += 1
            if not automate:
                _dump_bweb = input(f"[?] Dump Discord messages with this token? (yes/no): ").strip().lower()
                if _dump_bweb == "yes" and os.path.exists(_dc_script):
                    _dc_web_out = os.path.join(script_path, result_folder, "discord_dump")
                    os.makedirs(_dc_web_out, exist_ok=True)
                    try:
                        _r = subprocess.run([
                            sys.executable, _dc_script,
                            "--token", _btok,
                            "--dump-messages", "--attachments",
                            "--output", _dc_web_out,
                        ])
                        if _r.returncode != 0:
                            print(red(f"[-] discord_decrypt.py exited with code {_r.returncode}"))
                        else:
                            print(green(f"[+] Discord Web dump saved to {_dc_web_out}"))
                            _discord_json_to_csv(_dc_web_out)
                    except Exception as _bwe:
                        print(red(f"[-] Error running discord_decrypt.py: {_bwe}"))

        for root, dirs, files in os.walk(mount_path):
            # ---- qTox ----
            for file in files:
                if file.endswith(".tox"):
                    try:
                        writer.writerow({
                            'computer_name': computer_name,
                            'im_app': 'qTox',
                            'im_account': os.path.basename(file),
                            'im_password': '',  # mdp non stocké en clair
                            'file_path': os.path.join(root, file)
                        })
                        counter += 1
                    except Exception as e:
                        print(red(f"Error retrieving Psi+ information : {e}"))
            # ---- Pidgin ----
            if ".purple" in dirs:
                accounts_file = os.path.join(root, ".purple", "accounts.xml")
                if os.path.isfile(accounts_file):
                    try:
                        import xml.etree.ElementTree as ET
                        tree = ET.parse(accounts_file)
                        for account in tree.findall("account"):
                            username = account.find("name").text if account.find("name") is not None else ""
                            password = account.find("password").text if account.find("password") is not None else ""
                            writer.writerow({
                                'computer_name': computer_name,
                                'im_app': 'Pidgin',
                                'im_account': username,
                                'im_password': password,
                                'file_path': accounts_file
                            })
                            counter += 1
                    except Exception as e:
                        print(red(f"[-] Error parsing {accounts_file}: {e}"))

            # ---- Gajim ----
            if ".gajim" in dirs or "gajim" in dirs:
                db_file = os.path.join(root, ".local", "share", "gajim", "accounts")
                if not os.path.isfile(db_file):
                    db_file = os.path.join(root, ".gajim", "accounts")
                if os.path.isfile(db_file):
                    try:
                        conn = sqlite3.connect(db_file)
                        cursor = conn.cursor()
                        cursor.execute("SELECT name, password FROM accounts")
                        for acc, pwd in cursor.fetchall():
                            writer.writerow({
                                'computer_name': computer_name,
                                'im_app': 'Gajim',
                                'im_account': acc,
                                'im_password': pwd,
                                'file_path': db_file
                            })
                            counter += 1
                        conn.close()
                    except Exception as e:
                        print(red(f"[-] Error parsing {db_file}: {e}"))

            # ---- Profanity ----
            if ".profanity" in dirs or "profanity" in dirs:
                acc_file = os.path.join(root, ".profanity", "accounts")
                if os.path.isfile(acc_file):
                    try:
                        with open(acc_file, "r", encoding="utf-8") as af:
                            for line in af:
                                if line.strip() and not line.startswith("#"):
                                    parts = line.strip().split()
                                    if len(parts) >= 2:
                                        writer.writerow({
                                            'computer_name': computer_name,
                                            'im_app': 'Profanity',
                                            'im_account': parts[0],
                                            'im_password': parts[1] if len(parts) > 1 else '',
                                            'file_path': acc_file
                                        })
                                        counter += 1
                    except Exception as e:
                        print(red(f"[-] Error reading {acc_file}: {e}"))

            # ---- Telegram Desktop ----
            if "tdata" in dirs:
                opentele_venv = "/root/SCRIPTS/OpenTele/bin/python"
                if not os.path.exists(opentele_venv):
                    print(red(f"[!] OpenTele virtual env not found ! Fix this if you want to retrieve data from tdata directory."))

                    writer.writerow({
                        'computer_name': computer_name,
                        'im_app': 'Telegram Desktop',
                        'im_account': '',
                        'im_password': '',
                        'file_path': tdata_path
                    })
                    counter += 1
                    continue
                try:
                    tdata_path = os.path.join(root, "tdata")
                    code=f"""
from opentele.td import TDesktop
tdata_path = r\"{tdata_path}\"
try:
    tdesk = TDesktop(tdata_path)
    if not tdesk.isLoaded():
        print(f"[!] Impossible de charger {{tdata_path}}")
    else:
        for account in tdesk.accounts:
            print(f"Telegram account ID: {{account.UserId}}")
            print(f"Datacenter ID: {{account.MainDcId}}")
except BaseException as tdesktop_error:
    print(f"[!] Error loading {{tdata_path}} : {{tdesktop_error}}")
"""

                    result = subprocess.run(
                        [opentele_venv, "-c", code],
                        capture_output=True,
                        text=True
                    )

                        # Analyse la sortie pour extraire les informations
                    #print(result)
                    stdout = result.stdout.strip()
                    stderr = result.stderr.strip()
                    tg_user_id = ''

                    # Si stderr n'est pas vide, on enregistre l'erreur
                    if stderr:
                        error = stderr
                    # Sinon, on analyse stdout
                    elif stdout:
                        #print(stdout)
                        for line in stdout.split('\n'):
                            line = line.strip()
                            if line.startswith("Telegram account ID:"):
                                tg_user_id = line.split(":")[-1].strip()
                    writer.writerow({
                        'computer_name': computer_name,
                        'im_app': 'Telegram Desktop',
                        'im_account': tg_user_id,
                        'im_password': '',
                        'file_path': tdata_path
                    })
                    counter += 1


                except Exception as e:
                    print(red(f"Error retrieving Telegram information : {e}"))
                    writer.writerow({
                        'computer_name': computer_name,
                        'im_app': 'Telegram Desktop',
                        'im_account': '',
                        'im_password': '',
                        'file_path': tdata_path
                    })
                    counter += 1
                # --- Telegram IndexedDB extraction (offline, no network) ---
                _tg_indexeddb_csv = os.path.join(script_path, result_folder,
                                                  "windows_browser_indexeddb.csv")
                _tg_out_dir = os.path.join(script_path, result_folder)
                if os.path.isfile(_tg_indexeddb_csv):
                    try:
                        import importlib.util as _ilu
                        _tg_mod_path = os.path.join(os.path.dirname(__file__), "modules",
                                                     "telegram_retrieve.py")
                        _spec = _ilu.spec_from_file_location("telegram_retrieve", _tg_mod_path)
                        _tg_mod = _ilu.module_from_spec(_spec)
                        _spec.loader.exec_module(_tg_mod)
                        _tg_idb_result = _tg_mod.extract_indexeddb(
                            _tg_indexeddb_csv, computer_name, _tg_out_dir)
                        _tg_self = _tg_idb_result.get('self', {}) if _tg_idb_result else {}
                        if _tg_self or _tg_idb_result:
                            _tg_idb_account = (
                                f"{_tg_self.get('telegram_id', '')};"
                                f"@{_tg_self.get('username', '')};"
                                f"{_tg_self.get('phone', '')}"
                            ).strip(';')
                            writer.writerow({
                                'computer_name': computer_name,
                                'im_app':        'Telegram Web (IndexedDB)',
                                'im_account':    _tg_idb_account,
                                'im_password':   '',
                                'file_path':     _tg_indexeddb_csv,
                            })
                            counter += 1
                    except Exception as _tg_e:
                        print(yellow(f"[!] Telegram IndexedDB extraction skipped: {_tg_e}"))

                # --- Telegram dump via telegram_retrieve.py ---
                if not automate:
                    tdata_path_for_dump = os.path.join(root, "tdata")
                    if tdata_path_for_dump not in _telegram_dumped:
                        _telegram_dumped.add(tdata_path_for_dump)
                        dump_tg = input(f"[?] Telegram tdata found in {tdata_path_for_dump}. Dump messages & contacts via telegram_retrieve.py? (yes/no): ").strip().lower()
                        if dump_tg == "yes":
                            tg_script = os.path.join(os.path.dirname(__file__), "modules", "telegram_retrieve.py")
                            telegram_out = os.path.join(script_path, result_folder, "telegram_dump")
                            os.makedirs(telegram_out, exist_ok=True)
                            if os.path.exists(tg_script):
                                try:
                                    _tg_msg_csv = os.path.join(script_path, result_folder,
                                                                  "telegram_messages.csv")
                                    tg_result = subprocess.run([
                                        sys.executable, tg_script, tdata_path_for_dump,
                                        "--dump-messages", "--attachments",
                                        "--output", telegram_out,
                                        "--messages-csv", _tg_msg_csv,
                                    ])
                                    if tg_result.returncode != 0:
                                        print(red(f"[-] telegram_retrieve.py exited with code {tg_result.returncode}"))
                                    else:
                                        print(green(f"[+] Telegram dump saved to {telegram_out}"))
                                except Exception as tg_e:
                                    print(red(f"[-] Error running telegram_retrieve.py: {tg_e}"))
                            else:
                                print(red("[-] modules/telegram_retrieve.py not found — skipping Telegram dump."))
            # ---- Discord ----
            if "Discord" in dirs and not ("appdata" in root.lower() and "roaming" not in root.lower()):
                try:
                    discord_path = os.path.join(root, "Discord")
                    writer.writerow({
                        'computer_name': computer_name,
                        'im_app': 'Discord',
                        'im_account': '',
                        'im_password': '',
                        'file_path': discord_path
                    })
                    counter += 1
                except Exception as e:
                    print(red(f"Error retrieving Discord information : {e}"))
                if dpapi_masterkey_file and not automate:
                    _discord_path = os.path.join(root, "Discord")
                    if _discord_path not in _discord_dumped:
                        _discord_dumped.add(_discord_path)
                        dump_discord = input(f"[?] Discord found in {_discord_path}. Dump messages & attachments via discord_decrypt.py? (yes/no): ").strip().lower()
                        if dump_discord == "yes":
                            discord_script = os.path.join(os.path.dirname(__file__), "modules", "discord_decrypt.py")
                            discord_out = os.path.join(script_path, result_folder, "discord_dump")
                            os.makedirs(discord_out, exist_ok=True)
                            if os.path.exists(discord_script):
                                try:
                                    dc_result = subprocess.run(
                                        ["python3", discord_script, "--discord-dir", _discord_path,
                                         "--masterkey-file", dpapi_masterkey_file,
                                         "--dump-messages", "--attachments", "--output", discord_out]
                                    )
                                    if dc_result.returncode != 0:
                                        print(red(f"[-] discord_decrypt.py exited with code {dc_result.returncode}"))
                                    else:
                                        print(green(f"[+] Discord dump saved to {discord_out}"))
                                        _discord_json_to_csv(discord_out)
                                except Exception as dc_e:
                                    print(red(f"[-] Error running discord_decrypt.py: {dc_e}"))
                            else:
                                print(red("[-] modules/discord_decrypt.py not found — skipping Discord dump."))

            if "discord" in dirs and not ("appdata" in root.lower() and "roaming" not in root.lower()):
                user_id = ""
                email = ""
                username = ""
                token = ""
                _discord_lc_path = os.path.join(root, "discord")
                try:
                    scope_file = os.path.join(_discord_lc_path, "sentry", "scope_v3.json")
                    if os.path.exists(scope_file):
                        with open(scope_file, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        user_id = data.get("scope", {}).get("user", {}).get("id", "")
                        email   = data.get("scope", {}).get("user", {}).get("email", "")
                        username = data.get("scope", {}).get("user", {}).get("username", "")

                    # Attempt token extraction from IndexedDB/LevelDB without masterkey
                    discord_script = os.path.join(os.path.dirname(__file__), "modules", "discord_decrypt.py")
                    if os.path.exists(discord_script):
                        try:
                            import importlib.util
                            _spec = importlib.util.spec_from_file_location("discord_decrypt", discord_script)
                            _dc   = importlib.util.module_from_spec(_spec)
                            _spec.loader.exec_module(_dc)
                            from pathlib import Path as _Path
                            _results = _dc.find_discord_token(
                                discord_dir    = _Path(_discord_lc_path),
                                masterkey_dir  = None,
                                preloaded_keys = None,
                            )
                            if _results:
                                token = _results[0].get("token", "")
                                if token:
                                    print(green(f"[+] Discord plaintext token found for {username or email or user_id}"))
                        except Exception as _dc_e:
                            pass  # encrypted token without masterkey — expected, not an error

                    if user_id or token:
                        writer.writerow({
                            'computer_name': computer_name,
                            'im_app':        'Discord',
                            'im_account':    f"{user_id};{email}" if user_id else email,
                            'im_password':   token,
                            'file_path':     _discord_lc_path,
                        })
                        counter += 1

                except Exception as e:
                    print(red(f"Error retrieving Discord information : {e}"))

                if not automate:
                    if _discord_lc_path not in _discord_dumped:
                        _discord_dumped.add(_discord_lc_path)
                        # Propose dump if token found (no masterkey needed) OR if masterkey available
                        can_dump = bool(token) or bool(dpapi_masterkey_file)
                        if can_dump:
                            dump_discord_lc = input(f"[?] Discord found in {_discord_lc_path}. Dump messages & attachments? (yes/no): ").strip().lower()
                            if dump_discord_lc == "yes":
                                if os.path.exists(discord_script):
                                    discord_out = os.path.join(script_path, result_folder, "discord_dump")
                                    os.makedirs(discord_out, exist_ok=True)
                                    try:
                                        cmd = ["python3", discord_script, "--discord-dir", _discord_lc_path,
                                               "--dump-messages", "--attachments", "--output", discord_out]
                                        if dpapi_masterkey_file:
                                            cmd += ["--masterkey-file", dpapi_masterkey_file]
                                        dc_result = subprocess.run(cmd)
                                        if dc_result.returncode != 0:
                                            print(red(f"[-] discord_decrypt.py exited with code {dc_result.returncode}"))
                                        else:
                                            print(green(f"[+] Discord dump saved to {discord_out}"))
                                            _discord_json_to_csv(discord_out)
                                    except Exception as dc_e:
                                        print(red(f"[-] Error running discord_decrypt.py: {dc_e}"))
                                else:
                                    print(red("[-] modules/discord_decrypt.py not found."))
            # ---- Psi+ ----
            if "psi+" in dirs or "psi-plus" in dirs or ".psi" in dirs or "psi" in dirs:
                try:
                    acc_file = os.path.join(root, ".psi", "accounts.xml")
                    if os.path.isfile(acc_file):
                        writer.writerow({
                            'computer_name': computer_name,
                            'im_app': 'Psi+',
                            'im_account': '',
                            'im_password': '',
                            'file_path': acc_file
                        })
                        counter += 1
                except Exception as e:
                    print(red(f"Error retrieving Psi+ information : {e}"))
            if "Slack" in dirs:
                #print(root)
                try:
                    leveldb_dir = os.path.join(root, "Slack", "Local Storage", "leveldb")
                    if os.path.isdir(leveldb_dir):
                        #print(leveldb_dir)
                        user_id = None
                        user_file = None
                        token = None
                        token_file = None
            
                        # Parcourt tous les fichiers dans leveldb
                        for fname in os.listdir(leveldb_dir):
                            fpath = os.path.join(leveldb_dir, fname)
            
                            # Recherche user_id dans fichiers log
                            if fname.endswith(".log"):
                                try:
                                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                                        content = f.read()
                                        match = re.search(r'"user_id"\s*:\s*"([A-Z0-9]+)"', content)
                                        if match:
                                            user_id = match.group(1)
                                            user_file = fpath
                                except Exception:
                                    continue
            
                            # Recherche token xoxc dans fichiers .ldb
                            elif fname.endswith(".ldb"):
                                try:
                                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                                        content = f.read()
                                        match = re.search(r'(xoxc-[A-Za-z0-9\-]+)', content)
                                        if match:
                                            token = match.group(1)
                                            token_file = fpath
                                except Exception:
                                    continue

                        # Écrit dans le CSV si trouvé
                        if user_id and token:
                            writer.writerow({
                                'computer_name': computer_name,
                                'im_app': 'Slack',
                                'im_account': user_id,
                                'im_password': token,
                                'file_path': f"{user_file};{token_file}"
                            })
                            counter += 1
            
                except Exception as e:
                    print(red(f"Error retrieving Slack information : {e}"))

            # ---- Signal ----
            if "Signal" in dirs:
                config_file = os.path.join(root, "Signal", "config.json")
                if os.path.isfile(config_file):
                    try:
                            username = ""
                            password = ""
                            writer.writerow({
                                'computer_name': computer_name,
                                'im_app': 'Signal',
                                'im_account': username,
                                'im_password': password,
                                'file_path': config_file
                            })
                            counter += 1
                    except Exception as e:
                        print(red(f"[-] Error parsing {config_file}: {e}"))
                if dpapi_masterkey_file and not automate:
                    signal_dir = os.path.join(root, "Signal")
                    if signal_dir not in _signal_dumped:
                        _signal_dumped.add(signal_dir)
                        dump_signal = input(f"[?] Signal found in {signal_dir}. Dump messages & attachments via signal_decrypt.py? (yes/no): ").strip().lower()
                        if dump_signal == "yes":
                            signal_script = os.path.join(os.path.dirname(__file__), "modules", "signal_decrypt.py")
                            signal_out = os.path.join(script_path, result_folder, "signal_dump")
                            os.makedirs(signal_out, exist_ok=True)
                            if os.path.exists(signal_script):
                                try:
                                    sig_result = subprocess.run(
                                        ["python3", signal_script, "--signal-dir", signal_dir,
                                         "--masterkey-file", dpapi_masterkey_file,
                                         "--dump-messages", "--attachments", "--output", signal_out]
                                    )
                                    if sig_result.returncode != 0:
                                        print(red(f"[-] signal_decrypt.py exited with code {sig_result.returncode}"))
                                    else:
                                        print(green(f"[+] Signal dump saved to {signal_out}"))
                                except Exception as sig_e:
                                    print(red(f"[-] Error running signal_decrypt.py: {sig_e}"))
                            else:
                                print(red("[-] modules/signal_decrypt.py not found — skipping Signal dump."))
            
    if counter >= 1:        
        print(green(f"[+] Instant Messaging data have been written to {output_file} ({counter} rows)"))
    else:
        print(yellow(f"[-] No IM artefacts found."))

def get_mac_system_info(mac_root, mac_private, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_system_info.csv")
    print(yellow("[!] Retrieving macOS system information..."))

    info = {
        'computer_name': computer_name,
        'macos_version': '',
        'macos_build': '',
        'hostname': '',
        'installation_date': '',
        'timezone': '',
    }

    # macOS version
    sys_version_path = os.path.join(mac_root, "System/Library/CoreServices/SystemVersion.plist")
    if os.path.exists(sys_version_path):
        try:
            with open(sys_version_path, 'rb') as fh:
                plist = plistlib.load(fh)
            info['macos_version'] = plist.get('ProductUserVisibleVersion', plist.get('ProductVersion', ''))
            info['macos_build'] = plist.get('ProductBuildVersion', '')
        except Exception as e:
            print(red(f"[-] Error reading SystemVersion.plist: {e}"))

    # ComputerName / hostname from preferences.plist
    # Structure: plist['System']['System']['ComputerName']
    #            plist['System']['Network']['HostNames']['LocalHostName']
    prefs_path = os.path.join(mac_root, "Library/Preferences/SystemConfiguration/preferences.plist")
    if os.path.exists(prefs_path):
        try:
            with open(prefs_path, 'rb') as fh:
                plist = plistlib.load(fh)
            system_node = plist.get('System', {})
            cn = system_node.get('System', {}).get('ComputerName', '')
            if cn:
                info['computer_name'] = cn
            lhn = system_node.get('Network', {}).get('HostNames', {}).get('LocalHostName', '')
            if lhn:
                info['hostname'] = lhn
        except Exception as e:
            print(red(f"[-] Error reading preferences.plist: {e}"))

    # Fallback hostname from /etc/hostname (private-dir)
    hostname_file = os.path.join(mac_private, "etc/hostname")
    if os.path.exists(hostname_file) and not info['hostname']:
        try:
            with open(hostname_file) as fh:
                info['hostname'] = fh.read().strip()
        except Exception:
            pass

    # Timezone via symlink /etc/localtime → .../zoneinfo/<TZ>
    tz_file = os.path.join(mac_private, "etc/localtime")
    if os.path.islink(tz_file):
        try:
            tz_target = os.readlink(tz_file)
            info['timezone'] = re.sub(r'.*/zoneinfo/', '', tz_target)
        except Exception:
            pass

    # Installation date from install.log creation time
    install_log = os.path.join(mac_private, "var/log/install.log")
    if os.path.exists(install_log):
        try:
            st = os.stat(install_log)
            ts = getattr(st, 'st_birthtime', st.st_ctime)
            info['installation_date'] = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass

    try:
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=list(info.keys()))
            writer.writeheader()
            writer.writerow(info)
        print(green(f"[+] macOS system information written to {output_file}"))
    except Exception as e:
        print(red(f"[-] Error writing mac_system_info: {e}"))

    return info['computer_name']


def get_mac_network_info(mac_root, mac_private, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_network_info.csv")
    csv_columns = ['computer_name', 'interface', 'ip_address', 'netmask', 'gateway', 'dns_server']
    print(yellow("[!] Retrieving macOS network information..."))
    interfaces = []

    # Hardware interfaces list
    ni_plist = os.path.join(mac_root, "Library/Preferences/SystemConfiguration/NetworkInterfaces.plist")
    if os.path.exists(ni_plist):
        try:
            with open(ni_plist, 'rb') as fh:
                plist = plistlib.load(fh)
            for iface in plist.get('Interfaces', []):
                interfaces.append({
                    'computer_name': computer_name,
                    'interface': iface.get('BSD Name', ''),
                    'ip_address': '',
                    'netmask': '',
                    'gateway': '',
                    'dns_server': '',
                })
        except Exception as e:
            print(red(f"[-] Error reading NetworkInterfaces.plist: {e}"))

    # Static IP / gateway / DNS from preferences.plist NetworkServices
    prefs_path = os.path.join(mac_root, "Library/Preferences/SystemConfiguration/preferences.plist")
    if os.path.exists(prefs_path):
        try:
            with open(prefs_path, 'rb') as fh:
                plist = plistlib.load(fh)
            for _svc_id, svc in plist.get('NetworkServices', {}).items():
                iface_name = svc.get('Interface', {}).get('DeviceName', '')
                ipv4 = svc.get('IPv4', {})
                dns = svc.get('DNS', {})
                addresses = ipv4.get('Addresses', [])
                masks = ipv4.get('SubnetMasks', [])
                router = ipv4.get('Router', '')
                dns_list = dns.get('ServerAddresses', [])
                entry = {
                    'computer_name': computer_name,
                    'interface': iface_name,
                    'ip_address': addresses[0] if addresses else '',
                    'netmask': masks[0] if masks else '',
                    'gateway': router,
                    'dns_server': ','.join(dns_list),
                }
                updated = False
                for existing in interfaces:
                    if existing['interface'] == iface_name:
                        existing.update({k: v for k, v in entry.items() if v})
                        updated = True
                        break
                if not updated and iface_name:
                    interfaces.append(entry)
        except Exception as e:
            print(red(f"[-] Error reading preferences.plist (network): {e}"))

    # DHCP leases — enrich or add entries with actual IP, gateway, mask
    # Leases are stored in private-dir/var/db/dhcpclient/leases/<iface>.plist
    leases_dir = os.path.join(mac_private, "var/db/dhcpclient/leases")
    if os.path.isdir(leases_dir):
        for fname in os.listdir(leases_dir):
            if not fname.endswith('.plist'):
                continue
            lease_path = os.path.join(leases_dir, fname)
            try:
                with open(lease_path, 'rb') as fh:
                    lease = plistlib.load(fh)
                iface_name = lease.get('InterfaceName', fname.replace('.plist', ''))
                ip_addr    = lease.get('IPAddress', '')
                netmask    = lease.get('SubnetMask', '')
                gateway    = lease.get('RouterIPAddress', '')
                dns_list   = lease.get('DNSServers', [])
                dns_str    = ','.join(dns_list) if isinstance(dns_list, list) else str(dns_list)
                entry = {
                    'computer_name': computer_name,
                    'interface': iface_name,
                    'ip_address': ip_addr,
                    'netmask': netmask,
                    'gateway': gateway,
                    'dns_server': dns_str,
                }
                updated = False
                for existing in interfaces:
                    if existing['interface'] == iface_name:
                        for k, v in entry.items():
                            if v and not existing.get(k):
                                existing[k] = v
                        updated = True
                        break
                if not updated and iface_name:
                    interfaces.append(entry)
            except Exception as e:
                print(red(f"[-] Error reading DHCP lease {fname}: {e}"))

    if interfaces:
        with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
            writer.writeheader()
            writer.writerows(interfaces)
        print(green(f"[+] macOS network information written to {output_file}"))
    else:
        print(yellow("[!] No macOS network configuration found."))


def get_mac_user_groups(mac_root, mac_private, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_users_and_groups.csv")
    print(yellow("[!] Retrieving macOS users and groups..."))

    passwd_candidates = [
        os.path.join(mac_private, "etc/passwd"),
        os.path.join(mac_root, "private/etc/passwd"),
    ]
    group_candidates = [
        os.path.join(mac_private, "etc/group"),
        os.path.join(mac_root, "private/etc/group"),
    ]

    passwd_file = next((p for p in passwd_candidates if os.path.exists(p)), None)
    group_file = next((p for p in group_candidates if os.path.exists(p)), None)

    users = []
    if passwd_file:
        with open(passwd_file, 'r', errors='ignore') as fh:
            for line in fh:
                parts = line.strip().split(':')
                if len(parts) >= 7:
                    users.append({'username': parts[0], 'uid': parts[2], 'gid': parts[3], 'groups': []})

    if group_file:
        with open(group_file, 'r', errors='ignore') as fh:
            for line in fh:
                parts = line.strip().split(':')
                if len(parts) >= 4:
                    groupname = parts[0]
                    gid = parts[2]
                    members = parts[3].split(',') if parts[3] else []
                    for user in users:
                        if user['username'] in members or user['gid'] == gid:
                            user['groups'].append(groupname)

    with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=['computer_name', 'username', 'uid', 'gid', 'groups'])
        writer.writeheader()
        for user in users:
            writer.writerow({
                'computer_name': computer_name,
                'username': user['username'],
                'uid': user['uid'],
                'gid': user['gid'],
                'groups': ','.join(user['groups']),
            })
    print(green(f"[+] macOS users and groups written to {output_file}"))


def get_mac_installed_apps(mac_root, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_installed_apps.csv")
    csv_columns = ['computer_name', 'app_name', 'version', 'bundle_id', 'install_date', 'path']
    print(yellow("[!] Retrieving macOS installed applications..."))
    apps = []

    app_dirs = [os.path.join(mac_root, "Applications")]
    users_dir = os.path.join(mac_root, "Users")
    if os.path.isdir(users_dir):
        for user in os.listdir(users_dir):
            user_apps = os.path.join(users_dir, user, "Applications")
            if os.path.isdir(user_apps):
                app_dirs.append(user_apps)

    for apps_dir in app_dirs:
        if not os.path.isdir(apps_dir):
            continue
        for item in os.listdir(apps_dir):
            if not item.endswith('.app'):
                continue
            app_path = os.path.join(apps_dir, item)
            try:
                install_date = datetime.fromtimestamp(os.stat(app_path).st_ctime).strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                install_date = ''
            info_plist = os.path.join(app_path, "Contents/Info.plist")
            if os.path.exists(info_plist):
                try:
                    with open(info_plist, 'rb') as fh:
                        plist = plistlib.load(fh)
                    apps.append({
                        'computer_name': computer_name,
                        'app_name': plist.get('CFBundleName', item.replace('.app', '')),
                        'version': plist.get('CFBundleShortVersionString', plist.get('CFBundleVersion', '')),
                        'bundle_id': plist.get('CFBundleIdentifier', ''),
                        'install_date': install_date,
                        'path': app_path,
                    })
                except Exception:
                    apps.append({
                        'computer_name': computer_name,
                        'app_name': item.replace('.app', ''),
                        'version': '',
                        'bundle_id': '',
                        'install_date': install_date,
                        'path': app_path,
                    })

    with open(output_file, mode='w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=csv_columns)
        writer.writeheader()
        writer.writerows(apps)
    print(green(f"[+] macOS installed apps written to {output_file} ({len(apps)} entries)"))


def get_mac_browsing_history(mac_root, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_browsing_history.csv")
    csv_columns = ['computer_name', 'source', 'user', 'url_title', 'link', 'visit_date', 'source_file']
    print(yellow("[!] Retrieving macOS browsing history..."))
    counter = 0
    mac_epoch = datetime(2001, 1, 1)

    users_dir = os.path.join(mac_root, "Users")
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()

        if not os.path.isdir(users_dir):
            print(red(f"[-] Users directory not found: {users_dir}"))
            return

        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)
            if not os.path.isdir(user_dir):
                continue

            # ---- Safari ----
            safari_db = os.path.join(user_dir, "Library/Safari/History.db")
            if os.path.exists(safari_db):
                tmp = f"/tmp/safari_hist_{abs(hash(safari_db))}.sqlite"
                try:
                    shutil.copyfile(safari_db, tmp)
                    conn = sqlite3.connect(tmp)
                    cursor = conn.cursor()
                    cursor.execute("""
                        SELECT hv.visit_time, hi.url, hi.domain_expansion, hi.title
                        FROM history_visits hv
                        JOIN history_items hi ON hv.history_item = hi.id
                    """)
                    for visit_time, url, domain, title in cursor.fetchall():
                        try:
                            visit_dt = (mac_epoch + timedelta(seconds=visit_time)).strftime("%Y-%m-%d %H:%M:%S")
                        except Exception:
                            visit_dt = str(visit_time)
                        writer.writerow({
                            'computer_name': computer_name,
                            'source': 'Safari',
                            'user': user,
                            'url_title': title or domain or '',
                            'link': url,
                            'visit_date': visit_dt,
                            'source_file': safari_db,
                        })
                        counter += 1
                    conn.close()
                except Exception as e:
                    print(red(f"[-] Safari history error for {user}: {e}"))
                finally:
                    if os.path.exists(tmp):
                        os.remove(tmp)

            # ---- Chrome / Chromium / Edge — all profiles ----
            for browser_name, browser_dir_rel in [
                ("Chrome",   "Library/Application Support/Google/Chrome"),
                ("Chromium", "Library/Application Support/Chromium"),
                ("Edge",     "Library/Application Support/Microsoft Edge"),
            ]:
                browser_dir = os.path.join(user_dir, browser_dir_rel)
                if not os.path.isdir(browser_dir):
                    continue
                # Each immediate subdirectory of the browser dir that contains a "History"
                # file is a profile (Default, Profile 1, Profile 2, …)
                for profile_entry in os.listdir(browser_dir):
                    db_path = os.path.join(browser_dir, profile_entry, "History")
                    if not os.path.isfile(db_path):
                        continue
                    tmp = f"/tmp/chrome_hist_{abs(hash(db_path))}.sqlite"
                    try:
                        shutil.copyfile(db_path, tmp)
                        conn = sqlite3.connect(tmp)
                        cursor = conn.cursor()
                        cursor.execute("SELECT urls.url, urls.title, visits.visit_time FROM urls, visits WHERE urls.id = visits.url")
                        for url, title, visit_time in cursor.fetchall():
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': f"{browser_name}/{profile_entry}",
                                'user': user,
                                'url_title': title,
                                'link': url,
                                'visit_date': convert_chrome_time(visit_time),
                                'source_file': db_path,
                            })
                            counter += 1
                        conn.close()
                    except Exception as e:
                        print(red(f"[-] {browser_name}/{profile_entry} history error for {user}: {e}"))
                    finally:
                        if os.path.exists(tmp):
                            os.remove(tmp)

            # ---- Firefox ----
            ff_profiles = os.path.join(user_dir, "Library/Application Support/Firefox/Profiles")
            if os.path.isdir(ff_profiles):
                for profile in os.listdir(ff_profiles):
                    places = os.path.join(ff_profiles, profile, "places.sqlite")
                    if not os.path.exists(places):
                        continue
                    tmp = f"/tmp/ff_places_{abs(hash(places))}.sqlite"
                    try:
                        shutil.copyfile(places, tmp)
                        conn = sqlite3.connect(tmp)
                        cursor = conn.cursor()
                        cursor.execute("""
                            SELECT moz_places.url, moz_places.title, moz_historyvisits.visit_date
                            FROM moz_places, moz_historyvisits
                            WHERE moz_places.id = moz_historyvisits.place_id
                        """)
                        for url, title, visit_time in cursor.fetchall():
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': 'Firefox',
                                'user': user,
                                'url_title': title,
                                'link': url,
                                'visit_date': convert_firefox_time(visit_time),
                                'source_file': places,
                            })
                            counter += 1
                        conn.close()
                    except Exception as e:
                        print(red(f"[-] Firefox history error for {user}: {e}"))
                    finally:
                        if os.path.exists(tmp):
                            os.remove(tmp)

    if counter > 0:
        print(green(f"[+] macOS browsing history written to {output_file} ({counter} rows)"))
    else:
        print(yellow("[!] No macOS browsing history found."))


def get_mac_browsing_data(mac_root, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_browsing_data.csv")
    csv_columns = ['computer_name', 'source', 'user', 'ident', 'creds', 'platform', 'saved_date', 'source_file', 'profile']
    print(yellow("[!] Retrieving macOS browsing data (saved logins)..."))
    counter = 0

    users_dir = os.path.join(mac_root, "Users")
    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()

        if not os.path.isdir(users_dir):
            return

        for user in os.listdir(users_dir):
            user_dir = os.path.join(users_dir, user)
            if not os.path.isdir(user_dir):
                continue

            # ---- Chrome / Chromium / Edge — all profiles ----
            for browser_name, browser_dir_rel in [
                ("Chrome",   "Library/Application Support/Google/Chrome"),
                ("Chromium", "Library/Application Support/Chromium"),
            ]:
                browser_dir = os.path.join(user_dir, browser_dir_rel)
                if not os.path.isdir(browser_dir):
                    continue
                for profile_entry in os.listdir(browser_dir):
                    login_db = os.path.join(browser_dir, profile_entry, "Login Data")
                    if not os.path.isfile(login_db):
                        continue
                    tmp = f"/tmp/chrome_login_{abs(hash(login_db))}.sqlite"
                    try:
                        shutil.copyfile(login_db, tmp)
                        conn = sqlite3.connect(tmp)
                        cursor = conn.cursor()
                        try:
                            cursor.execute("SELECT origin_url, username_value, password_value, date_created FROM logins")
                            for url, username, password, date_created in cursor.fetchall():
                                writer.writerow({
                                    'computer_name': computer_name,
                                    'source': browser_name,
                                    'user': user,
                                    'ident': username or '',
                                    'creds': password or '',
                                    'platform': url or '',
                                    'saved_date': convert_chrome_time(date_created) if date_created else '',
                                    'source_file': login_db,
                                    'profile': profile_entry,
                                })
                                counter += 1
                        except Exception as e:
                            print(yellow(f"[~] Skipping logins table in {login_db}: {e}"))
                        try:
                            cursor.execute("SELECT origin_domain, username_value, update_time FROM stats")
                            for url, username, update_time in cursor.fetchall():
                                writer.writerow({
                                    'computer_name': computer_name,
                                    'source': f'{browser_name} (stats)',
                                    'user': user,
                                    'ident': username or '',
                                    'creds': '',
                                    'platform': url or '',
                                    'saved_date': convert_chrome_time(update_time) if update_time else '',
                                    'source_file': login_db,
                                    'profile': profile_entry,
                                })
                                counter += 1
                        except Exception:
                            pass
                        conn.close()
                    except Exception as e:
                        print(red(f"[-] Error processing {browser_name}/{profile_entry} logins for {user}: {e}"))
                    finally:
                        if os.path.exists(tmp):
                            os.remove(tmp)

            # ---- Firefox ----
            ff_profiles_dir = os.path.join(user_dir, "Library/Application Support/Firefox/Profiles")
            if not os.path.isdir(ff_profiles_dir):
                continue
            try:
                firefox_root = ff_profiles_dir.split("Profiles")[0]
                decrypt_script = os.path.join(os.path.dirname(__file__), "modules", "firefox_decrypt.py")

                for profile in os.listdir(ff_profiles_dir):
                    login_path = os.path.join(ff_profiles_dir, profile, "logins.json")
                    if not os.path.exists(login_path):
                        continue

                    if os.path.exists(decrypt_script):
                        try:
                            list_profiles = subprocess.run(
                                ["python3", decrypt_script, "-l", firefox_root],
                                capture_output=True, text=True
                            )
                            profile_lines = [l for l in list_profiles.stdout.splitlines() if l.strip()]
                            for idx in range(1, len(profile_lines) + 1):
                                result = subprocess.run(
                                    ["python3", decrypt_script, "-n", "-c", str(idx), firefox_root],
                                    capture_output=True, text=True
                                )
                                platform_url, ident, creds = "", "", ""
                                for line in result.stdout.splitlines():
                                    if "Website:" in line:
                                        platform_url = line.split("Website:")[1].strip()
                                    elif "Username:" in line:
                                        ident = line.split("Username:")[1].strip(" '")
                                    elif "Password:" in line:
                                        creds = line.split("Password:")[1].strip(" '")
                                        writer.writerow({
                                            'computer_name': computer_name,
                                            'source': 'Firefox (decrypted)',
                                            'user': user,
                                            'ident': ident,
                                            'creds': creds,
                                            'platform': platform_url,
                                            'saved_date': '',
                                            'source_file': login_path,
                                            'profile': profile,
                                        })
                                        counter += 1
                        except Exception as e:
                            print(red(f"[-] Firefox decrypt error: {e}"))

                    # Encrypted reference
                    tmp = f"/tmp/ff_logins_{abs(hash(login_path))}.json"
                    try:
                        shutil.copyfile(login_path, tmp)
                        with open(tmp, 'r', encoding='utf-8') as jf:
                            data = json.load(jf)
                        for entry in data.get('logins', []):
                            ts = entry.get('timeCreated')
                            saved = datetime.fromtimestamp(ts / 1000).strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts, (int, float)) else ''
                            writer.writerow({
                                'computer_name': computer_name,
                                'source': 'Firefox',
                                'user': user,
                                'ident': entry.get('usernameField', '') or entry.get('encryptedUsername', ''),
                                'creds': entry.get('encryptedPassword', ''),
                                'platform': entry.get('hostname', ''),
                                'saved_date': saved,
                                'source_file': login_path,
                                'profile': profile,
                            })
                            counter += 1
                    except Exception as e:
                        print(red(f"[-] Firefox logins.json error: {e}"))
                    finally:
                        if os.path.exists(tmp):
                            os.remove(tmp)
            except Exception as e:
                print(red(f"[-] Firefox logins error for {user}: {e}"))

    if counter:
        print(green(f"[+] macOS browsing data written to {output_file} ({counter} rows)"))
    else:
        print(yellow("[!] No macOS browsing data found."))


def get_mac_browsing_hindsight(computer_name, mac_root):
    print(green("[+] Browsing artifacts (Hindsight) for macOS"))
    print(yellow("[!] Retrieving macOS browser history via Hindsight..."))

    users_dir = os.path.join(mac_root, "Users")
    browsers = {
        "chrome":   "Library/Application Support/Google/Chrome",
        "chromium": "Library/Application Support/Chromium",
        "edge":     "Library/Application Support/Microsoft Edge",
        "firefox":  "Library/Application Support/Firefox",
    }
    hindsight_script = "hindsight/hindsight.py"

    if not os.path.isdir(users_dir):
        print(yellow(f"[!] {users_dir} not found, skipping Hindsight."))
        return

    for user in os.listdir(users_dir):
        user_path = os.path.join(users_dir, user)
        if not os.path.isdir(user_path):
            continue
        for browser, rel_path in browsers.items():
            browser_path = os.path.join(user_path, rel_path)
            if not os.path.exists(browser_path):
                continue
            output_name = os.path.join(script_path, result_folder, f"hindsight_mac_{browser}_{user}")
            cmd = ["python3", hindsight_script, "-i", browser_path, "-f", "jsonl", "-o", output_name]
            print(f"[+] Running Hindsight for {browser} ({user})")
            try:
                subprocess.run(cmd, capture_output=True, text=True)
                jsonl_file = f"{output_name}.jsonl"
                output_csv = os.path.join(script_path, result_folder, "mac_browser_indexeddb.csv")
                csv_columns = ['computer_name', 'type', 'source', 'origin', 'key', 'value', 'indexeddb_database', 'date']
                if os.path.exists(jsonl_file):
                    with open(output_csv, mode='a', newline='', encoding='utf-8') as f_out:
                        writer = csv.DictWriter(f_out, fieldnames=csv_columns)
                        writer.writeheader()
                        with open(jsonl_file, 'r', encoding='utf-8', errors='ignore') as f_in:
                            for line in f_in:
                                try:
                                    data = json.loads(line)
                                    if data.get("source_long") != "Chrome IndexedDB":
                                        continue
                                    message = data.get("message", "")
                                    timestamp = ""
                                    m = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', message)
                                    if m:
                                        try:
                                            timestamp = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").strftime("%Y-%m-%d %H:%M:%S")
                                        except Exception:
                                            pass
                                    writer.writerow({
                                        'computer_name': computer_name,
                                        'type': data.get("source_long", ""),
                                        'source': data.get("profile", ""),
                                        'origin': data.get("origin", ""),
                                        'key': data.get("key", ""),
                                        'value': data.get("value", ""),
                                        'indexeddb_database': data.get("database", ""),
                                        'date': timestamp,
                                    })
                                except Exception:
                                    continue
            except Exception as e:
                print(red(f"[-] Hindsight error for {browser}: {e}"))

    print(green("[+] macOS Hindsight extraction finished"))


def get_mac_connections(mac_root, mac_private, computer_name):
    output_file = os.path.join(script_path, result_folder, "mac_connections.csv")
    csv_columns = ['computer_name', 'connection_date', 'user', 'src_ip', 'source_file']
    print(yellow("[!] Retrieving macOS connections..."))
    counter = 0

    with open(output_file, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=csv_columns)
        writer.writeheader()

        # ---- SSH from system.log / secure.log ----
        log_candidates = [
            os.path.join(mac_private, "var/log/secure.log"),
            os.path.join(mac_private, "var/log/system.log"),
        ]
        for log_path in log_candidates:
            if not os.path.exists(log_path):
                continue
            try:
                with open(log_path, 'r', encoding='utf-8', errors='ignore') as lf:
                    for line in lf:
                        if 'sshd' not in line:
                            continue
                        if 'Accepted' not in line and 'Disconnect' not in line:
                            continue
                        parts = line.split()
                        try:
                            connection_date = " ".join(parts[:3])
                            user = parts[parts.index("for") + 1] if "for" in parts else ''
                            src_ip = parts[parts.index("from") + 1] if "from" in parts else ''
                            if not src_ip:
                                continue
                            writer.writerow({
                                'computer_name': computer_name,
                                'connection_date': connection_date,
                                'user': user,
                                'src_ip': src_ip,
                                'source_file': log_path,
                            })
                            counter += 1
                        except (IndexError, ValueError):
                            continue
            except Exception as e:
                print(red(f"[-] Error reading {log_path}: {e}"))

        # ---- Wi-Fi known networks ----
        wifi_plist = os.path.join(mac_root, "Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist")
        if os.path.exists(wifi_plist):
            try:
                with open(wifi_plist, 'rb') as fh:
                    plist = plistlib.load(fh)
                for ssid_key, net_info in plist.get('KnownNetworks', {}).items():
                    ssid = net_info.get('SSIDString', ssid_key)
                    last_joined = net_info.get('LastJoined', '')
                    if hasattr(last_joined, 'strftime'):
                        last_joined = last_joined.strftime("%Y-%m-%d %H:%M:%S")
                    writer.writerow({
                        'computer_name': computer_name,
                        'connection_date': str(last_joined),
                        'user': '',
                        'src_ip': f"WiFi:{ssid}",
                        'source_file': wifi_plist,
                    })
                    counter += 1
            except Exception as e:
                print(red(f"[-] Error reading WiFi preferences: {e}"))

    if counter > 0:
        df = pd.read_csv(output_file)
        df = df.drop_duplicates()
        df.to_csv(output_file, index=False)
        print(green(f"[+] macOS connections written to {output_file} ({counter} entries)"))
        enrich_thread = threading.Thread(
            target=_enrich_connections_background,
            args=(output_file,),
            daemon=False,   # see comment on the "ip-enrichment" thread above
            name="ip-enrichment-mac",
        )
        enrich_thread.start()
        print(yellow("[!] IP enrichment started in background (asn, country, ip_type, tor_exit)..."))
    else:
        print(yellow("[!] No macOS connections found."))


##############################################################
# End of macOS functions
##############################################################

def determine_platform(mount_path):
    linux_indicators = ['etc', 'var', 'usr']
    windows_indicators = ['Windows', 'Program Files', 'Users']
    mac_root_indicators = ['System', 'Applications', 'Library']

    try:
        dirs = os.listdir(mount_path)
    except FileNotFoundError:
        return "Mount point not found"

    # macOS structure: root/ + private-dir/ subdirectories
    if 'root' in dirs and 'private-dir' in dirs:
        root_sub = os.path.join(mount_path, 'root')
        try:
            root_dirs = os.listdir(root_sub)
            mac_count = sum(1 for d in root_dirs if d in mac_root_indicators)
            if mac_count >= 2:
                return "macOS"
        except Exception:
            pass

    linux_count = sum(1 for d in dirs if d in linux_indicators)
    windows_count = sum(1 for d in dirs if d in windows_indicators)

    if linux_count > windows_count:
        return "Linux"
    elif windows_count > linux_count:
        return "Windows"
    else:
        return "Unknown"

def get_inode_table(computer_name, real_image, sub_part, byte_offset, image_format):
    print(yellow(f"[+] Extracting Inode Table from {real_image} (offset {byte_offset})..."))

    # Init SleuthKit
    try:
        img = pytsk3.Img_Info(real_image)
        fs = pytsk3.FS_Info(img, offset=byte_offset)
    except Exception as e:
        print(red(f"[-] pytsk3 FS_Info failed: {e}"))
        return

    output_csv = os.path.join(script_path, result_folder, "linux_inode_table.csv")
    inode_list = []
    threads = 8

    # Équivalent switch-case pour fls
    if image_format == "qcow2":
        fls_cmd = ["fls", "-r", "-p", "-o", "0", sub_part]
    elif image_format == "raw" or image_format == "img":
        fls_cmd = ["fls", "-r", "-p", "-o", str(byte_offset // 512), real_image]
    elif image_format == "e01":
        fls_cmd = ["fls", "-r", "-p", "-o", str(byte_offset // 512), real_image]
    else:
        print(red("[-] Unsupported image format for fls"))
        return

    try:
        fls_output = subprocess.check_output(fls_cmd, stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")
    except Exception as e:
        print(red(f"[-] Failed to run fls: {e}"))
        return

    for line in fls_output.strip().splitlines():
        match = re.search(r'([0-9]+):\s+(.*)$', line)
        if match:
            inode = match.group(1)
            source_path = match.group(2)
            inode_list.append((inode, source_path))

    # Écriture CSV
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["computer_name", "inode", "deleted", "source_path", "ctime", "mtime", "atime"])
        for inode, source_path in inode_list:
            try:
                entry = fs.open_meta(inode=int(inode))
                deleted = not bool(entry.info.meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC)
                ctime = entry.info.meta.crtime
                mtime = entry.info.meta.mtime
                atime = entry.info.meta.atime
                writer.writerow([computer_name, inode, deleted, source_path, ctime, mtime, atime])
            except:
                continue
    df = pd.read_csv(output_csv)
    for col in ["ctime", "mtime", "atime"]:
        df[col] = pd.to_datetime(df[col], unit='s', errors='coerce')
    df.to_csv(output_csv, index=False)

    print(green(f"[+] Inode Table written to {output_csv}"))




def get_mft(computer_name, image_path, byte_offset):
    print(yellow("[+] Extracting Master File Table (MFT)..."))
    mft_raw_path = f"{script_path}/{result_folder}/mft.raw"
    mft_csv_path = f"{script_path}/{result_folder}/mft_parsed.csv"

    try:
        # Extraction brute avec icat
        os.system(f"icat -o {byte_offset // 512} {image_path} 0 > {mft_raw_path}")
        print(green(f"[+] MFT raw extracted to {mft_raw_path}"))

        # Analyse avec analyzeMFT.py
        #os.system(f"analyzeMFT.py -f {mft_raw_path} -o {mft_csv_path}")
        #os.system(f"analyzemft -f {mft_raw_path} -o {mft_csv_path}")
        result = subprocess.run(
            ["analyzemft", "-f", mft_raw_path, "-o", mft_csv_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True
        )
        if result.returncode != 0:
            print(f"Erreur analyzemft : {result.stderr}")

        if os.path.exists(mft_csv_path):
            df = pd.read_csv(mft_csv_path)
            df['computer_name'] = computer_name
            # analyzeMFT decodes filenames straight from the raw $FILE_NAME
            # attribute bytes (UTF-16LE, errors='replace') with no control-
            # character filtering. A corrupted/deleted MFT entry can decode
            # to a "filename" containing a raw \r/\n -- still valid RFC4180
            # CSV once quoted, but it breaks any line-oriented consumer.
            # Escape the same way as the zsh/Claude Code/Aider histories.
            for col in ('Filename', 'Filepath'):
                if col in df.columns:
                    df[col] = df[col].apply(
                        lambda v: _escape_command_field(v) if isinstance(v, str) else v
                    )
            df.to_csv(mft_csv_path, index=False)
            print(green(f"[+] MFT parsed to {mft_csv_path}"))
            #os.remove(mft_raw_path)

    except Exception as e:
        print(red(f"[-] Error extracting or parsing MFT: {e}"))

def detect_format_by_magic(path):
    """
    Identify disk image format from magic bytes.
    Returns one of: 'qcow2', 'e01', 'vmdk', 'vdi', 'raw', or None if unreadable.
    """
    try:
        with open(path, "rb") as f:
            header = f.read(512)
    except Exception:
        return None

    if header[:4] == b"QFI\xfb":
        return "qcow2"
    if header[:3] == b"EVF":
        return "e01"
    if header[:4] in (b"KDMV", b"COWD"):
        return "vmdk"
    if len(header) >= 0x44 and header[0x40:0x44] == b"\x7f\x10\xda\xbe":
        return "vdi"
    if len(header) >= 512 and header[510:512] == b"\x55\xaa":
        return "raw"
    return "raw"


def auto_select_partition(partitions, real_image):
    """
    Hybrid auto-selection of the OS partition:
    1. Exclude EFI, swap, extended, BIOS boot partitions by type ID
    2. Exclude partitions smaller than 2 GiB (boot, recovery)
    3. Set aside LVM physical volumes (handled separately by mount_lvm_partition)
    4. Probe remaining candidates by temporarily mounting them read-only
       and checking for Linux/Windows OS indicators
    5. Fall back to the largest candidate if no indicators found, or to the
       largest LVM physical volume if no plain candidate exists at all
    Returns the 1-based partition number, or None on failure. The caller is
    responsible for checking the chosen partition's type ID and routing it to
    mount_lvm_partition() when it is an LVM physical volume ('8e'/'fd').
    """
    SKIP_TYPE_IDS = {'5', 'f', 'ee', 'ef', '82', 'ab', 'de', 'fb', 'fc'}
    SKIP_KEYWORDS = ['extended', 'efi system', 'bios boot', 'swap', 'linux swap',
                     'étendu', 'système efi', 'amorçage bios', 'hidden',
                     'windows re', 'hibernation', 'recovery']
    LVM_TYPE_IDS  = {'8e', 'fd'}

    LINUX_INDICATORS   = ['etc/os-release', 'etc/passwd', 'bin/bash']
    WINDOWS_INDICATORS = ['Windows/System32', 'Windows/system32', 'Users']

    MIN_SECTORS = 4 * 1024 * 1024  # 2 GiB in 512-byte sectors

    candidates   = []
    lvm_detected = []

    for i, line in enumerate(partitions, 1):
        cols = line.split()
        if not cols:
            continue

        bootable = '*' in cols
        s = 2 if bootable else 1  # index of Start sector column

        try:
            sectors = int(cols[s + 2])
        except (IndexError, ValueError):
            sectors = 0

        type_id   = cols[s + 4].lower() if len(cols) > s + 4 else ''
        type_desc = ' '.join(cols[s + 5:]).lower() if len(cols) > s + 5 else ''

        if type_id in LVM_TYPE_IDS:
            lvm_detected.append((i, sectors, line.strip()))
            continue

        if type_id in SKIP_TYPE_IDS:
            continue
        if any(k in type_desc for k in SKIP_KEYWORDS):
            continue
        if sectors < MIN_SECTORS:
            continue

        candidates.append((i, sectors, line.strip()))

    if lvm_detected:
        print(yellow("[!] LVM physical volume(s) detected:"))
        for num, _, l in lvm_detected:
            print(f"    Partition {num}: {l}")

    if not candidates:
        if lvm_detected:
            lvm_detected.sort(key=lambda x: x[1], reverse=True)
            best_i, _, best_line = lvm_detected[0]
            print(yellow(f"[!] No plain OS partition candidate — using largest LVM physical volume ({best_i}): {best_line}"))
            return best_i
        print(red("[-] No valid OS partition candidates found after filtering."))
        return None

    # Probe from largest to smallest
    candidates.sort(key=lambda x: x[1], reverse=True)
    print(yellow(f"[!] Probing {len(candidates)} candidate(s) for OS indicators..."))

    for i, sectors, line_str in candidates:
        cols     = line_str.split()
        bootable = '*' in cols
        s        = 2 if bootable else 1
        try:
            start_sector = int(cols[s])
        except (IndexError, ValueError):
            continue

        byte_offset = start_sector * 512
        probe_dir   = f"/tmp/mat_probe_{i}"
        os.makedirs(probe_dir, exist_ok=True)

        mounted   = False
        found_os  = None
        try:
            # First try with norecovery (ext4); fall back without (NTFS)
            for mount_opts in [f"ro,norecovery,offset={byte_offset}",
                               f"ro,offset={byte_offset}"]:
                r = subprocess.run(
                    ["mount", "-o", mount_opts, real_image, probe_dir],
                    capture_output=True, text=True, timeout=10
                )
                if r.returncode == 0:
                    mounted = True
                    break

            if mounted:
                for indicator in LINUX_INDICATORS:
                    if os.path.exists(os.path.join(probe_dir, indicator)):
                        found_os = "Linux"
                        break
                if not found_os:
                    for indicator in WINDOWS_INDICATORS:
                        if os.path.exists(os.path.join(probe_dir, indicator)):
                            found_os = "Windows"
                            break
        except Exception:
            pass
        finally:
            subprocess.run(["umount", probe_dir], capture_output=True)
            try:
                os.rmdir(probe_dir)
            except Exception:
                pass

        if found_os:
            print(green(f"[+] Partition {i} → {found_os} OS detected: {line_str}"))
            return i

    # Fallback: largest surviving candidate
    best_i, _, best_line = candidates[0]
    print(yellow(f"[!] No OS indicators found via probe. Falling back to largest partition ({best_i}): {best_line}"))
    return best_i


def mount_lvm_partition(real_image, byte_offset, sectors, mount_path):
    """
    Mounts an LVM physical volume found inside `real_image` at `byte_offset`:
    1. Maps just that partition to its own loop device (losetup -o/--sizelimit),
       since LVM tools need a real block device, not an offset-mount.
    2. Rescans LVM metadata and activates the volume group(s) found on it.
    3. Probes each resulting logical volume (same technique as
       auto_select_partition) to find the one holding the root filesystem,
       mounts it at `mount_path`.
    4. Best-effort mounts any other LV in the same VG whose name matches a
       common mountpoint (var, home, usr, opt, tmp) onto that subdirectory
       of `mount_path`, mirroring a typical split LVM layout.
    Returns True on success, False on failure. Nothing is torn down on success
    (loop device / VG are left active), consistent with how E01/qcow2 images
    are left attached after this script runs.
    """
    size_bytes = sectors * 512
    loop_dev = None
    try:
        loop_dev = subprocess.check_output(
            ["losetup", "-o", str(byte_offset), "--sizelimit", str(size_bytes), "-f", "--show", real_image],
            text=True
        ).strip()
        print(yellow(f"[!] LVM physical volume mapped to {loop_dev} (offset {byte_offset}, size {size_bytes} bytes)"))

        subprocess.run(["vgscan", "--mknodes"], capture_output=True)
        subprocess.run(["pvscan", "--cache", loop_dev], capture_output=True)

        pvs_out = subprocess.check_output(["pvs", "--noheadings", "-o", "vg_name", loop_dev], text=True)
        vg_names = sorted({l.strip() for l in pvs_out.splitlines() if l.strip()})
        if not vg_names:
            print(red(f"[-] No volume group found on {loop_dev}"))
            subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
            return False

        for vg_name in vg_names:
            subprocess.run(["vgchange", "-ay", vg_name], check=True, capture_output=True)

        lvs_out = subprocess.check_output(
            ["lvs", "--noheadings", "-o", "lv_name,lv_path", "--separator", "|", *vg_names],
            text=True
        )
        lvs = []
        for line in lvs_out.splitlines():
            parts = [p.strip() for p in line.strip().split("|")]
            if len(parts) == 2 and parts[1]:
                lvs.append((parts[0], parts[1]))

        if not lvs:
            print(red(f"[-] No logical volumes found in {', '.join(vg_names)}"))
            for vg_name in vg_names:
                subprocess.run(["vgchange", "-an", vg_name], capture_output=True)
            subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
            return False

        print(green(f"[+] Activated {len(lvs)} logical volume(s): {', '.join(n for n, _ in lvs)}"))

        LINUX_INDICATORS   = ['etc/os-release', 'etc/passwd', 'bin/bash']
        WINDOWS_INDICATORS = ['Windows/System32', 'Windows/system32', 'Users']
        SUB_MOUNT_KEYWORDS = ['var', 'home', 'usr', 'opt', 'tmp']

        root_lv  = None
        remaining = []
        for lv_name, lv_path in lvs:
            probe_dir = f"/tmp/mat_lvm_probe_{lv_name}"
            os.makedirs(probe_dir, exist_ok=True)
            found_os = None
            try:
                r = subprocess.run(["mount", "-o", "ro,norecovery", lv_path, probe_dir],
                                    capture_output=True, text=True, timeout=10)
                if r.returncode != 0:
                    r = subprocess.run(["mount", "-o", "ro", lv_path, probe_dir],
                                        capture_output=True, text=True, timeout=10)
                if r.returncode == 0:
                    for indicator in LINUX_INDICATORS:
                        if os.path.exists(os.path.join(probe_dir, indicator)):
                            found_os = "Linux"
                            break
                    if not found_os:
                        for indicator in WINDOWS_INDICATORS:
                            if os.path.exists(os.path.join(probe_dir, indicator)):
                                found_os = "Windows"
                                break
            except Exception:
                pass
            finally:
                subprocess.run(["umount", probe_dir], capture_output=True)
                try:
                    os.rmdir(probe_dir)
                except Exception:
                    pass

            if found_os and root_lv is None:
                root_lv = (lv_name, lv_path, found_os)
            else:
                remaining.append((lv_name, lv_path))

        if root_lv is None:
            root_lv = (lvs[0][0], lvs[0][1], "Unknown")
            remaining = lvs[1:]
            print(yellow(f"[!] No OS indicators found via probe. Falling back to first LV: {root_lv[0]}"))

        root_name, root_path, found_os = root_lv
        try:
            subprocess.run(["mount", "-o", "ro,norecovery", root_path, mount_path], check=True)
        except subprocess.CalledProcessError:
            subprocess.run(["mount", "-o", "ro", root_path, mount_path], check=True)
        print(green(f"[+] Mounted LV '{root_name}' ({found_os}) at {mount_path}"))

        for lv_name, lv_path in remaining:
            matched_kw = next((kw for kw in SUB_MOUNT_KEYWORDS if kw in lv_name.lower()), None)
            if not matched_kw:
                print(yellow(f"[!] LV '{lv_name}' doesn't match a known mountpoint name — left unmounted (available at {lv_path})"))
                continue
            sub_mount = os.path.join(mount_path, matched_kw)
            if not os.path.isdir(sub_mount):
                print(yellow(f"[!] Skipping LV '{lv_name}': {sub_mount} doesn't exist on the root filesystem"))
                continue
            try:
                try:
                    subprocess.run(["mount", "-o", "ro,norecovery", lv_path, sub_mount], check=True)
                except subprocess.CalledProcessError:
                    subprocess.run(["mount", "-o", "ro", lv_path, sub_mount], check=True)
                print(green(f"[+] Mounted LV '{lv_name}' at {sub_mount}"))
            except Exception as e:
                print(red(f"[-] Failed to mount LV '{lv_name}' at {sub_mount}: {e}"))

        return True

    except Exception as e:
        print(red(f"[-] Failed to activate LVM volume: {e}"))
        if loop_dev:
            subprocess.run(["losetup", "-d", loop_dev], capture_output=True)
        return False


def _mount_boot_companion(real_image, partitions, exclude_part_num, mount_path):
    """
    LVM setups often keep /boot on its own plain partition (GRUB can't read
    LVM directly). After mounting the LVM root at `mount_path`, look for such
    a companion partition among the others and mount it at mount_path/boot.
    Best-effort: prints a warning and returns without raising if none found.
    """
    boot_dir = os.path.join(mount_path, "boot")
    if not os.path.isdir(boot_dir):
        return

    SKIP_TYPE_IDS   = {'5', 'f', 'ee', 'ef', 'ab', 'de', 'fb', 'fc', '8e', 'fd'}
    BOOT_INDICATORS = ['grub', 'vmlinuz']

    for i, line in enumerate(partitions, 1):
        if i == exclude_part_num:
            continue
        cols = line.split()
        if not cols:
            continue

        bootable = '*' in cols
        s = 2 if bootable else 1
        try:
            start_sector = int(cols[s])
            sectors      = int(cols[s + 2])
        except (IndexError, ValueError):
            continue

        type_id = cols[s + 4].lower() if len(cols) > s + 4 else ''
        if type_id in SKIP_TYPE_IDS:
            continue

        byte_offset = start_sector * 512
        size_bytes  = sectors * 512
        probe_dir   = f"/tmp/mat_boot_probe_{i}"
        os.makedirs(probe_dir, exist_ok=True)
        loop_dev   = None
        found_boot = False
        try:
            # A dedicated losetup (rather than mount's own offset=/implicit-loop
            # handling) is required here: mount_lvm_partition() already attached
            # a loop device to this same real_image for the LVM PV, and asking
            # `mount -o offset=` to set up a second implicit loop on a file that
            # already has one fails ("existing loop device for <file>").
            loop_dev = subprocess.check_output(
                ["losetup", "-o", str(byte_offset), "--sizelimit", str(size_bytes), "-f", "--show", real_image],
                text=True
            ).strip()
            r = subprocess.run(["mount", "-o", "ro,norecovery", loop_dev, probe_dir],
                                capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                r = subprocess.run(["mount", "-o", "ro", loop_dev, probe_dir],
                                    capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                entries = [e.lower() for e in os.listdir(probe_dir)]
                found_boot = any(any(ind in e for ind in BOOT_INDICATORS) for e in entries)
        except Exception:
            pass
        finally:
            subprocess.run(["umount", probe_dir], capture_output=True)
            try:
                os.rmdir(probe_dir)
            except Exception:
                pass
            if not found_boot and loop_dev:
                subprocess.run(["losetup", "-d", loop_dev], capture_output=True)

        if found_boot:
            try:
                subprocess.run(["mount", "-o", "ro,norecovery", loop_dev, boot_dir], check=True)
            except subprocess.CalledProcessError:
                subprocess.run(["mount", "-o", "ro", loop_dev, boot_dir], check=True)
            print(green(f"[+] Mounted separate /boot partition {i} at {boot_dir}"))
            return

    print(yellow("[!] No separate /boot partition found to mount."))


def parse_bitlocker_recovery_password(raw):
    """
    Extracts the 48-digit BitLocker numerical recovery password from `raw`,
    tolerating the whole blob PowerShell prints (manage-bde -protectors -get /
    Get-BitLockerVolume), e.g.:
        Numerical Password:
            ID: {XXXXXXXX-XXXX-...}
            Password:
                123456-123456-123456-123456-123456-123456-123456-123456
    as well as a bare "123456-123456-...-123456" or 48 digits with no
    separators at all. Returns the clean 48-digit string, or None if no
    48-digit recovery key could be found in `raw`.
    """
    if not raw:
        return None
    m = re.search(r'(?:\d[\s-]*){48}', raw)
    if not m:
        return None
    clean = re.sub(r'[^0-9]', '', m.group(0))
    return clean if len(clean) == 48 else None


def is_bitlocker_partition(real_image, byte_offset):
    """
    Probes whether the partition at `byte_offset` inside `real_image` is
    BitLocker-encrypted. Deliberately reuses dislocker-metadata's own
    signature check (-FVE-FS- / MSWIN4.1) instead of re-implementing
    byte-offset magic parsing — returns False only on a clean signature
    mismatch; any other outcome (metadata parsed fine, or a parse error past
    the signature check, e.g. an unsupported volume GUID) is treated as
    "this is BitLocker", since the volume may still be decryptable with
    dislocker itself even when dislocker-metadata's own parsing is pickier.
    Returns False (silently) if dislocker-metadata isn't installed.
    """
    if not shutil.which("dislocker-metadata"):
        return False
    result = subprocess.run(
        ["dislocker-metadata", "-V", real_image, "-o", str(byte_offset)],
        capture_output=True, text=True
    )
    if result.returncode == 0:
        return True
    # dislocker logs its errors to stdout, not stderr — check both anyway in
    # case that changes in a future version.
    combined = (result.stdout or '') + (result.stderr or '')
    return "doesn't match the BitLocker's ones" not in combined


def mount_bitlocker_partition(real_image, byte_offset, recovery_password, mount_path):
    """
    Decrypts a BitLocker-encrypted partition found inside `real_image` at
    `byte_offset`, using dislocker and the numerical recovery password:
    1. `dislocker -V real_image -O byte_offset -p<password>` decrypts the
       volume through FUSE, exposing a virtual `dislocker-file` (a plain NTFS
       container) inside a dedicated fuse mountpoint — this works directly
       against the raw image at an offset, no dedicated loop device needed.
    2. That virtual file is itself mounted read-only at `mount_path`, exactly
       like any other NTFS partition handled elsewhere in this script.
    Returns True on success, False on failure. Nothing is torn down on
    success — the fuse mount and the final mount are both left active,
    consistent with how E01/qcow2/LVM volumes are left attached after this
    script runs.
    """
    if not shutil.which("dislocker"):
        print(red("[-] dislocker isn't installed — cannot mount this BitLocker volume (apt install dislocker)."))
        return False

    clean_password = re.sub(r'[^0-9]', '', recovery_password or '')
    if len(clean_password) != 48:
        print(red(f"[-] BitLocker recovery password must be 48 digits once separators are stripped (got {len(clean_password)})."))
        return False
    # dislocker's own -p parser (is_valid_key() in recovery_password.c) requires
    # the password in the exact dashed 55-char format (8 blocks of 6 digits
    # separated by '-') — a bare 48-digit string fails its length check and
    # silently falls through to "Unable to grab VMK or FVEK".
    dashed_password = '-'.join(clean_password[i:i + 6] for i in range(0, 48, 6))

    fuse_dir = None
    for i in range(10):
        candidate = "/mnt/mat_dislocker" if i == 0 else f"/mnt/mat_dislocker_{i}"
        if not os.path.ismount(candidate):
            os.makedirs(candidate, exist_ok=True)
            fuse_dir = candidate
            break
    if fuse_dir is None:
        print(red("[-] No free dislocker fuse mount point found"))
        return False

    print(yellow(f"[!] Decrypting BitLocker volume (offset {byte_offset}) via dislocker..."))
    result = subprocess.run(
        ["dislocker", "-V", real_image, "-O", str(byte_offset),
         f"-p{dashed_password}", "-r", "--", fuse_dir],
        capture_output=True, text=True
    )

    dislocker_file = os.path.join(fuse_dir, "dislocker-file")
    if result.returncode != 0 or not os.path.exists(dislocker_file):
        print(red(f"[-] dislocker failed to decrypt the volume: {result.stderr.strip() or result.stdout.strip()}"))
        subprocess.run(["umount", fuse_dir], capture_output=True)
        return False

    print(green(f"[+] BitLocker volume decrypted, virtual NTFS container at {dislocker_file}"))

    try:
        subprocess.run(["mount", "-o", "ro,loop", dislocker_file, mount_path], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        print(red(f"[-] Failed to mount decrypted volume: {e.stderr.decode(errors='replace') if e.stderr else e}"))
        subprocess.run(["umount", fuse_dir], capture_output=True)
        return False

    print(green(f"[+] Mounted decrypted BitLocker volume at {mount_path}"))
    return True


def index_results(platform, tag):
    """
    Launch logstash against the Logstash conf matching the detected
    platform (linux_environment.conf / windows_environment.conf), with
    CASE_TAG (and CASE_PATH, the case's result folder) set in the
    environment so the conf's "${CASE_TAG:unknown}" / "${CASE_PATH}"
    references pick them up — see linux_environment.conf / windows_environment.conf,
    whose `file` input's `path` and `tags` are parameterized this way.
    """
    conf_by_platform = {
        "Linux": "/etc/logstash/conf.d/linux_environment.conf",
        "Windows": "/etc/logstash/conf.d/windows_environment.conf",
    }
    conf_path = conf_by_platform.get(platform)
    if not conf_path:
        print(yellow(f"[!] No Logstash conf defined for platform '{platform}', skipping indexing"))
        return
    if not os.path.isfile(conf_path):
        print(red(f"[-] Logstash conf not found: {conf_path}, skipping indexing"))
        return
    if not tag:
        print(yellow("[!] No tag provided, skipping indexing"))
        return

    logstash_bin = shutil.which("logstash") or "/usr/share/logstash/bin/logstash"
    case_path = os.path.join(script_path, result_folder)
    print(yellow(f"[!] Indexing case '{tag}' ({case_path}) via {conf_path} ..."))

    env = dict(os.environ, CASE_TAG=tag, CASE_PATH=case_path)
    try:
        result = subprocess.run([logstash_bin, "--path.settings", "/etc/logstash", "-f", conf_path], env=env)
        if result.returncode == 0:
            print(green(f"[+] Indexing complete (tag={tag})"))
        else:
            print(red(f"[-] logstash exited with code {result.returncode}"))
    except FileNotFoundError:
        print(red(f"[-] logstash binary not found (tried: {logstash_bin})"))
    except Exception as e:
        print(red(f"[-] Error launching logstash: {e}"))


def check_dmg_prerequisites():
    """
    Verify that the tools required to process .dmg images are present:
    dmg2img (dmg -> raw img conversion), apfs-fuse + apfsutil (APFS volumes),
    and hfsplus kernel filesystem support (older, pre-APFS dmg images).
    Prints install instructions and returns False if something is missing.
    """
    missing = [tool for tool in ("dmg2img", "apfs-fuse", "apfsutil") if shutil.which(tool) is None]

    hfsplus_ok = True
    try:
        with open("/proc/filesystems") as f:
            hfsplus_ok = "hfsplus" in f.read()
    except Exception:
        hfsplus_ok = True  # can't verify from here, don't block on it

    if not hfsplus_ok:
        subprocess.run(["modprobe", "hfsplus"], capture_output=True)
        try:
            with open("/proc/filesystems") as f:
                hfsplus_ok = "hfsplus" in f.read()
        except Exception:
            hfsplus_ok = True

    if missing or not hfsplus_ok:
        print(red("[-] Missing prerequisites for .dmg processing:"))
        if missing:
            print(red(f"    Missing tool(s): {', '.join(missing)}"))
        if not hfsplus_ok:
            print(red("    hfsplus kernel filesystem support unavailable (modprobe hfsplus failed)"))
        print(yellow(
            "\n[!] Install with:\n"
            "    apt update\n"
            "    apt install -y cmake libfuse3-dev git build-essential libbz2-dev pkg-config dmg2img hfsplus hfsprogs\n\n"
            "    git clone https://github.com/sgan81/apfs-fuse.git\n"
            "    cd apfs-fuse\n"
            "    git submodule init\n"
            "    git submodule update\n"
            "    mkdir build && cd build\n"
            "    cmake ..\n"
            "    make\n"
            "    ln -s $(pwd)/apfs-fuse /usr/bin/\n"
            "    ln -s $(pwd)/apfsutil /usr/bin/\n"
            "    ln -s $(pwd)/apfs-dump-quick /usr/bin/\n"
        ))
        return False
    return True


def detect_dmg_fs_type(img_path):
    """
    Inspect a raw .img (converted from a .dmg by dmg2img) and identify its
    filesystem: 'apfs' (APFS container, possibly behind a partition table),
    'hfsplus', or None if unrecognized.
    """
    try:
        with open(img_path, "rb") as f:
            data = f.read(2048)
    except Exception:
        return None

    # Direct APFS container (NXSB magic at offset 0x20)
    if data[0x20:0x24] == b"NXSB":
        return "apfs"
    # Direct HFS+ / HFSX volume header at offset 1024
    if data[1024:1026] in (b"H+", b"HX"):
        return "hfsplus"

    # Partitioned image (GPT/APM): apfsutil/apfs-fuse auto-detect the APFS
    # partition on their own, so only probe explicitly for HFS+ here via blkid.
    try:
        out = subprocess.check_output(["blkid", "-o", "value", "-s", "TYPE", img_path],
                                       text=True, stderr=subprocess.DEVNULL).strip()
        if out == "apfs":
            return "apfs"
        if out in ("hfsplus", "hfs"):
            return "hfsplus"
    except Exception:
        pass

    # Last resort: apfsutil can find an APFS container behind a partition
    # table on its own — ask it directly.
    try:
        probe = subprocess.run(["apfsutil", img_path], capture_output=True, text=True, timeout=30)
        if "Volume " in probe.stdout:
            return "apfs"
    except Exception:
        pass

    return None


def find_hfsplus_offset(img_path):
    """
    Locate an HFS+/HFSX volume inside img_path, either at offset 0 or within
    a partition table (Apple Partition Map / GPT / MBR). Returns the byte
    offset of the volume, or None if not found.
    """
    try:
        with open(img_path, "rb") as f:
            f.seek(1024)
            if f.read(2) in (b"H+", b"HX"):
                return 0
    except Exception:
        pass

    try:
        output = subprocess.check_output(["fdisk", "-l", img_path], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return None

    lines = output.strip().splitlines()
    found = False
    for line in lines:
        if line.startswith("Device") or line.startswith("Périphérique"):
            found = True
            continue
        if not found or not line.strip():
            continue
        cols = line.split()
        bootable = '*' in cols
        s = 2 if bootable else 1
        try:
            start_sector = int(cols[s])
        except (IndexError, ValueError):
            continue
        offset = start_sector * 512
        try:
            with open(img_path, "rb") as f:
                f.seek(offset + 1024)
                if f.read(2) in (b"H+", b"HX"):
                    return offset
        except Exception:
            continue
    return None


def list_apfs_volumes(img_path):
    """
    Run apfsutil against an APFS container image and parse its volume list.
    Returns a list of dicts: {"id": int, "role": str, "name": str}
    """
    try:
        output = subprocess.run(["apfsutil", img_path], capture_output=True, text=True, timeout=60).stdout
    except Exception as e:
        print(red(f"[-] Failed to run apfsutil: {e}"))
        return []

    volumes = []
    current = None
    for line in output.splitlines():
        m = re.match(r'^Volume\s+(\d+)', line)
        if m:
            if current:
                volumes.append(current)
            current = {"id": int(m.group(1)), "role": "", "name": ""}
            continue
        if current is None:
            continue
        m = re.match(r'^Role:\s*(.*)$', line)
        if m:
            current["role"] = m.group(1).strip()
            continue
        m = re.match(r"^Name:\s*(.*?)(?:\s*\(Case-(?:in)?sensitive\))?$", line)
        if m:
            current["name"] = m.group(1).strip()
            continue
    if current:
        volumes.append(current)
    return volumes


def select_apfs_volumes(volumes):
    """
    Choose the System (root) and Data (private) volumes among an APFS
    volume list. Falls back to a single combined volume for pre-Catalina
    layouts that never split System/Data.
    Returns (system_volume, data_volume_or_None).
    """
    system_vol = next((v for v in volumes if "system" in v["role"].lower()), None)
    data_vol = next((v for v in volumes if "data" in v["role"].lower()), None)

    if system_vol is None:
        excluded = {"preboot", "recovery", "vm", "update", "baseband", "xart",
                    "hardware", "backup", "prelogin", "installer"}
        candidates = [v for v in volumes
                      if not any(k in v["role"].lower() for k in excluded)]
        system_vol = candidates[0] if candidates else (volumes[0] if volumes else None)

    return system_vol, data_vol


def _replace_with_symlink(path, target):
    """Replace path (dir/symlink/file, if it exists) with a symlink to target."""
    if os.path.islink(path):
        os.remove(path)
    elif os.path.isdir(path):
        os.rmdir(path)
    elif os.path.exists(path):
        os.remove(path)
    os.symlink(target, path)


def mount_dmg_image(image_path, mount_path):
    """
    Convert a .dmg with dmg2img, detect its filesystem (APFS or HFS+), and
    mount it so that mount_path/root (+ mount_path/private-dir for the
    modern macOS System/Data split) matches the layout expected by
    determine_platform() and the get_mac_* functions.
    Returns True on success.
    """
    if not check_dmg_prerequisites():
        return False

    os.makedirs(mount_path, exist_ok=True)
    root_dir = os.path.join(mount_path, "root")
    private_dir = os.path.join(mount_path, "private-dir")
    os.makedirs(root_dir, exist_ok=True)

    dmg_dir = os.path.dirname(os.path.abspath(image_path))
    stem = os.path.splitext(os.path.basename(image_path))[0]
    img_path = os.path.join(dmg_dir, f"{stem}.img")

    print(yellow(f"[+] Converting {image_path} to raw image with dmg2img..."))
    try:
        result = subprocess.run(["dmg2img", "-s", "-i", image_path, "-o", img_path],
                                 capture_output=True, text=True)
        if result.returncode != 0 or not os.path.isfile(img_path) or os.path.getsize(img_path) == 0:
            print(red(f"[-] dmg2img failed: {result.stderr.strip()}"))
            return False
        print(green(f"[+] Converted to {img_path}"))
    except Exception as e:
        print(red(f"[-] dmg2img failed: {e}"))
        return False

    fs_type = detect_dmg_fs_type(img_path)
    print(yellow(f"[+] Detected filesystem: {fs_type or 'unknown'}"))

    if fs_type == "apfs":
        volumes = list_apfs_volumes(img_path)
        if not volumes:
            print(red("[-] apfsutil found no APFS volumes in the image."))
            return False

        print(yellow("[+] APFS volumes found:"))
        for v in volumes:
            print(f"    Volume {v['id']}: role='{v['role']}' name='{v['name']}'")

        system_vol, data_vol = select_apfs_volumes(volumes)
        if system_vol is None:
            print(red("[-] Could not determine which APFS volume to mount as root."))
            return False

        print(green(f"[+] Mounting volume {system_vol['id']} ('{system_vol['name']}') at {root_dir}"))
        try:
            subprocess.run(["apfs-fuse", "-o", "ro", "-v", str(system_vol["id"]), img_path, root_dir],
                            check=True)
        except Exception as e:
            print(red(f"[-] Failed to mount APFS system volume: {e}"))
            return False

        if data_vol is not None:
            os.makedirs(private_dir, exist_ok=True)
            print(green(f"[+] Mounting volume {data_vol['id']} ('{data_vol['name']}') at {private_dir}"))
            try:
                subprocess.run(["apfs-fuse", "-o", "ro", "-v", str(data_vol["id"]), img_path, private_dir],
                                check=True)
            except Exception as e:
                print(red(f"[-] Failed to mount APFS data volume: {e}"))
                return False
        else:
            print(yellow("[!] No dedicated Data volume found (pre-Catalina layout) — "
                          "using the system volume for private-dir as well."))
            _replace_with_symlink(private_dir, root_dir)

    elif fs_type == "hfsplus":
        offset = find_hfsplus_offset(img_path)
        if offset is None:
            print(red("[-] Could not locate an HFS+ volume in the converted image."))
            return False
        try:
            subprocess.run(["mount", "-t", "hfsplus", "-o", f"ro,loop,offset={offset}", img_path, root_dir],
                            check=True)
            print(green(f"[+] Mounted HFS+ volume at {root_dir} (offset {offset})"))
        except Exception as e:
            print(red(f"[-] Failed to mount HFS+ volume: {e}"))
            return False
        # HFS+ dmg images predate the System/Data split — everything lives under root.
        _replace_with_symlink(private_dir, root_dir)

    else:
        print(red("[-] Unrecognized filesystem in the converted image (neither APFS nor HFS+)."))
        return False

    return True


parser = argparse.ArgumentParser(
    description="""Mount and Triage. Python Forensic Script

Exemple :
    python3 MaT.py -f /mnt/folder/image.E01 -d /mnt/mounted_analysis_folder -t 6
""",
    formatter_class=argparse.RawTextHelpFormatter
)

parser.add_argument("-f", "--image", required=False, help="Path to disk image (.raw, .img, .qcow2, .E01, .dmg)")
parser.add_argument("-d", "--mount", required=True, help="Mount directory")
parser.add_argument("-t", "--threads", required=False, type=int, default=4, help="Number of threads")
parser.add_argument("--automate", action="store_true",
                    help="Non-interactive mode: auto-select the OS partition and run full triage without prompts")
parser.add_argument("--online", action="store_true",
                    help="Allow outbound internet calls for crypto address verification "
                         "(bitcoin_txid lookup against mempool.space). Off by default — "
                         "without it, bitcoin_txid matches are left as 'unknown' instead of verified.")
parser.add_argument("--tag", required=False, default="", metavar="TAG",
                    help="Case tag for Logstash indexing (sets CASE_TAG/CASE_PATH for "
                         "linux_environment.conf / windows_environment.conf). With --automate, "
                         "indexing runs automatically if --tag is set (skipped otherwise). "
                         "Without --automate, you're prompted interactively instead.")
parser.add_argument("--image-directory", dest="image_directory", required=False, metavar="DIR",
                    help="Directory containing disk images. Triage all images found (.E01, .raw, .img, .qcow2, .001, .dmg).\n"
                         "-d becomes the base directory; mount points are created as <-d>/<image_stem>/.\n"
                         "Implies --automate. Mutually exclusive with -f/--image.")
parser.add_argument("--bitlocker-password", dest="bitlocker_password", required=False, metavar="PASSWORD",
                    help="BitLocker numerical recovery password for an encrypted partition, decrypted "
                         "automatically via dislocker. Accepts the raw 48-digit key, the dashed form "
                         "(123456-123456-...-123456), or the whole blob PowerShell prints "
                         "(manage-bde -protectors -get / Get-BitLockerVolume), 'Numerical Password: "
                         "ID: ... Password: ...' included — the 48-digit key is extracted from it.")
parser.add_argument("--dpapi-masterkey", dest="dpapi_masterkey_file", required=False, metavar="FILE",
                    help="Path to a text file containing already-decrypted DPAPI user masterkey(s) "
                         "(e.g. from mimikatz's dpapi::masterkey), one per line as '{GUID}:{key-hex}' "
                         "or a bare hex key. Used to decrypt Chrome/Brave/Edge saved passwords found on "
                         "the mounted image, via chromium_blob_decrypt.py (requires pip install dpapick3 "
                         "termcolor).")
args = parser.parse_args()

image_path = args.image
mount_path = args.mount
threads_number = args.threads
automate = args.automate
online = args.online
tag = args.tag
bitlocker_password = parse_bitlocker_recovery_password(args.bitlocker_password)
if args.bitlocker_password and not bitlocker_password:
    print(red("[-] --bitlocker-password: couldn't find a 48-digit recovery key in the value provided."))
    sys.exit(1)

if args.dpapi_masterkey_file and not os.path.exists(args.dpapi_masterkey_file):
    print(red(f"[-] --dpapi-masterkey: file not found: {args.dpapi_masterkey_file}"))
    sys.exit(1)

if args.image_directory:
    img_dir = Path(args.image_directory)
    if not img_dir.is_dir():
        print(red(f"[-] --image-directory: '{img_dir}' is not a valid directory."))
        sys.exit(1)
    if image_path:
        print(red("[-] --image-directory and -f/--image are mutually exclusive."))
        sys.exit(1)

    # Only pick the first file of a series (.E01, .001) — not .E02/.002 etc.
    BATCH_EXTS = {'.e01', '.raw', '.img', '.qcow2', '.001', '.dmg'}
    images = sorted([
        f for f in img_dir.iterdir()
        if f.is_file() and f.suffix.lower() in BATCH_EXTS
    ])

    if not images:
        print(red(f"[-] No image files ({', '.join(BATCH_EXTS)}) found in '{img_dir}'."))
        sys.exit(1)

    print(green(f"[+] {len(images)} image(s) found in '{img_dir}':"))
    for img in images:
        print(f"    {img.name}")

    base_mount = Path(mount_path)
    errors = []

    for img in images:
        mount_point = base_mount / img.stem
        mount_point.mkdir(parents=True, exist_ok=True)

        print(green(f"\n{'=' * 64}"))
        print(green(f"[+] Processing : {img.name}"))
        print(green(f"    Mount point: {mount_point}"))
        print(green(f"{'=' * 64}"))

        cmd = [sys.executable, os.path.realpath(__file__),
               "-f", str(img),
               "-d", str(mount_point),
               "--automate",
               "-t", str(threads_number)]
        result = subprocess.run(cmd)

        if result.returncode != 0:
            msg = f"[-] Failed on '{img.name}' (exit code {result.returncode})"
            print(red(msg))
            errors.append(msg)

    print(green(f"\n[+] Batch complete — {len(images) - len(errors)}/{len(images)} image(s) processed successfully."))
    for e in errors:
        print(red(e))
    sys.exit(0 if not errors else 1)

if image_path:
    if not os.path.isfile(image_path):
        print(red(f"[-] Image file does not exist: {image_path}"))
        sys.exit(1)

    is_lvm_mount = False
    is_bitlocker_mount = False

    # Détection du format
    ext = image_path.lower().split('.')[-1]
    is_dmg = ext == "dmg"

    if is_dmg:
        print("[+] Detected DMG image (macOS disk image)...")
        image_format = "dmg"
        real_image = image_path
        if not mount_dmg_image(image_path, mount_path):
            sys.exit(1)
    else:
        is_img = ext == "img"
        is_raw = ext == "raw"
        is_001 = ext == "001"
        is_e01 = ext == "e01"
        is_qcow = ext == "qcow2"
        real_image = image_path

        # Détection par magic bytes — corrige l'extension si besoin
        magic_format = detect_format_by_magic(image_path)
        ext_format = ("e01" if is_e01 else
                      "qcow2" if is_qcow else
                      "raw" if (is_001 or is_raw or is_img) else None)

        if magic_format and ext_format and magic_format != ext_format:
            print(yellow(f"[!] Extension suggests '{ext_format}' but magic bytes say '{magic_format}' — using magic bytes."))
            is_e01  = magic_format == "e01"
            is_qcow = magic_format == "qcow2"
            is_img  = is_raw = is_001 = magic_format == "raw"
        elif ext_format is None and magic_format:
            print(yellow(f"[!] Unknown extension '{ext}', magic bytes identified as '{magic_format}'."))
            is_e01  = magic_format == "e01"
            is_qcow = magic_format == "qcow2"
            is_img  = is_raw = is_001 = magic_format == "raw"

        # --- E01 ---
        if is_e01:
            print("[+] Detected E01 image, mounting with ewfmount...")
            image_format = "e01"
            try:
                for i in range(10):
                    ewf_mountpoint = "/mnt/ewf" if i == 0 else f"/mnt/ewf_{i}"
                    if not os.path.ismount(ewf_mountpoint):
                        os.makedirs(ewf_mountpoint, exist_ok=True)
                        break
                else:
                    print(red("[-] No free ewf mount point found"))
                    sys.exit(1)

                subprocess.run(["ewfmount", image_path, ewf_mountpoint], check=True)
                real_image = os.path.join(ewf_mountpoint, "ewf1")
            except Exception as e:
                print(red(f"[-] Failed to mount E01 image: {e}"))
                sys.exit(1)

        # --- QCOW2 ---
        elif is_qcow:
            print("[+] Detected QCOW2 image, attaching with qemu-nbd...")
            image_format = "qcow2"
            try:
                subprocess.run(["modprobe", "nbd"], check=True)
                nbd_device = None
                for i in range(16):
                    candidate = f"/dev/nbd{i}"
                    result = subprocess.run(["fdisk", "-l", candidate],
                                            capture_output=True, text=True)
                    if result.returncode != 0:
                        nbd_device = candidate
                        break
                if not nbd_device:
                    print(red("[-] No free /dev/nbdX device found"))
                    sys.exit(1)

                subprocess.run(["qemu-nbd", "--connect", nbd_device, image_path], check=True)
                real_image = nbd_device
                time.sleep(2)
            except Exception as e:
                print(red(f"[-] Failed to attach QCOW2 image: {e}"))
                sys.exit(1)
        elif is_001 or is_raw or is_img:
            print("[+] Detected RAW image")
            image_format = "raw"



        # --- Partitions ---
        try:
            output = subprocess.check_output(["fdisk", "-l", real_image], text=True)
        except Exception as e:
            print(red(f"[-] Failed to run fdisk: {e}"))
            sys.exit(1)

        lines = output.strip().splitlines()
        partitions = []
        found = False
        for line in lines:
            if line.startswith("Device") or line.startswith("Périphérique"):
                found = True
                continue
            if found and line.strip():
                partitions.append(line)

        if not partitions:
            print(yellow("[!] No partitions found — trying direct mount (no partition table)."))
            image_stem = os.path.splitext(os.path.basename(image_path))[0]
            fallback_mount = os.path.join(mount_path, image_stem)
            if not os.path.exists(fallback_mount):
                os.makedirs(fallback_mount)

            if is_bitlocker_partition(real_image, 0):
                print(yellow("[!] Whole-image volume is BitLocker-encrypted."))
                if not bitlocker_password:
                    print(red("[-] No --bitlocker-password provided — cannot decrypt this volume. Aborting."))
                    sys.exit(1)
                if not mount_bitlocker_partition(real_image, 0, bitlocker_password, fallback_mount):
                    print(red("[-] Failed to mount BitLocker volume."))
                    sys.exit(1)
                is_bitlocker_mount = True
                mount_path = fallback_mount
            else:
                try:
                    subprocess.run(["mount", "-o", "ro,norecovery", real_image, fallback_mount], check=True)
                    print(green(f"[+] Mounted directly at {fallback_mount}"))
                    mount_path = fallback_mount
                except subprocess.CalledProcessError:
                    try:
                        subprocess.run(["mount", "-o", "ro", real_image, fallback_mount], check=True)
                        print(green(f"[+] Mounted directly at {fallback_mount} (ro only)"))
                        mount_path = fallback_mount
                    except Exception as e:
                        print(red(f"[-] Direct mount failed: {e}"))
                        sys.exit(1)
        else:
            print(yellow("\n[+] Partitions found:"))
            for i, part in enumerate(partitions, 1):
                print(f"{i}: {part}")

            if automate:
                part_num = auto_select_partition(partitions, real_image)
                if part_num is None:
                    print(red("[-] --automate: could not determine OS partition. Aborting."))
                    sys.exit(1)
            else:
                try:
                    part_num = int(input("\n[?] Enter the number of the partition to mount: "))
                    if not (1 <= part_num <= len(partitions)):
                        raise ValueError
                except:
                    print(red("[-] Invalid input"))
                    sys.exit(1)

            chosen_line = partitions[part_num - 1].split()
            if "*" in chosen_line:
                offset_sector = int(chosen_line[2])
            else:
                offset_sector = int(chosen_line[1])
            byte_offset = offset_sector * 512
            sub_part = chosen_line[0]

            bootable_cols = chosen_line
            s = 2 if "*" in bootable_cols else 1
            part_type_id = bootable_cols[s + 4].lower() if len(bootable_cols) > s + 4 else ''
            try:
                part_sectors = int(bootable_cols[s + 2])
            except (IndexError, ValueError):
                part_sectors = 0

            # --- Montage ---
            if not os.path.exists(mount_path):
                os.makedirs(mount_path)

            if part_type_id in ('8e', 'fd'):
                print(yellow(f"[!] Partition {part_num} is an LVM physical volume — activating via losetup/vgchange..."))
                if not mount_lvm_partition(real_image, byte_offset, part_sectors, mount_path):
                    print(red("[-] Failed to mount LVM volume."))
                    sys.exit(1)
                is_lvm_mount = True
                _mount_boot_companion(real_image, partitions, part_num, mount_path)
            elif is_bitlocker_partition(real_image, byte_offset):
                print(yellow(f"[!] Partition {part_num} is BitLocker-encrypted."))
                if not bitlocker_password:
                    print(red("[-] No --bitlocker-password provided — cannot decrypt this volume. Aborting."))
                    sys.exit(1)
                if not mount_bitlocker_partition(real_image, byte_offset, bitlocker_password, mount_path):
                    print(red("[-] Failed to mount BitLocker volume."))
                    sys.exit(1)
                is_bitlocker_mount = True
            else:
                # norecovery isn't a valid option for every filesystem (e.g. exFAT
                # rejects it outright: "fsconfig() failed: exfat: Unknown parameter
                # 'norecovery'") — try it first (needed for ext4/XFS/NTFS journal
                # replay avoidance), then fall back without it.
                try:
                    subprocess.run(["mount", "-o", f"ro,norecovery,offset={byte_offset}", real_image, mount_path], check=True)
                    print(green(f"[+] Mounted partition {part_num} at {mount_path} (offset {byte_offset})"))
                except subprocess.CalledProcessError:
                    try:
                        subprocess.run(["mount", "-o", f"ro,offset={byte_offset}", real_image, mount_path], check=True)
                        print(green(f"[+] Mounted partition {part_num} at {mount_path} (offset {byte_offset}, ro only)"))
                    except Exception as e:
                        print(red(f"[-] Failed to mount: {e}"))
                        sys.exit(1)
                except Exception as e:
                    print(red(f"[-] Failed to mount: {e}"))
                    sys.exit(1)


if not os.path.exists(mount_path):
    os.makedirs(mount_path)
    print(green(f"[+] Created mount point: {mount_path}"))


if len(sys.argv) > 1:
    #mount_path = sys.argv[1]
    if not mount_path.endswith('/'):
        mount_path += '/'
    script_path = os.path.dirname(os.path.realpath(__file__))
    normalized_mount_path = os.path.normpath(mount_path)
    platform = determine_platform(mount_path)
    # Ne pas créer de dossier si le chemin est vide ou '/' mais continuer le script
    if os.path.isdir(mount_path):
        result_folder = os.path.basename(normalized_mount_path)
        # Si le chemin est non vide et non la racine '/'
        if result_folder and result_folder != '/':
            try:
                os.makedirs(result_folder, exist_ok=True)  # Créer le dossier si possible
                print(f"Result folder {script_path}/{result_folder} created")
            except OSError as e:
                print(f"Error creating folder {result_folder}: {e}")
        if platform == "Linux":
            computer_name = get_system_info(mount_path)
            if image_path and not is_lvm_mount and not is_bitlocker_mount:
                get_inode_table(computer_name, real_image, sub_part, byte_offset, image_format)
            elif image_path and is_lvm_mount:
                print(yellow("[!] Skipping inode table extraction: byte offset isn't meaningful on an LVM logical volume."))
            elif image_path and is_bitlocker_mount:
                print(yellow("[!] Skipping inode table extraction: byte offset isn't meaningful on a decrypted BitLocker volume."))
            get_network_info(mount_path, computer_name)
            get_linux_mount_point(mount_path, computer_name)
            get_users_and_groups(mount_path, computer_name)
            list_installed_apps(mount_path, computer_name)
            list_connections(mount_path, computer_name)
            list_services(mount_path, computer_name)
            get_command_history(mount_path, computer_name)
            get_firewall_rules(mount_path, computer_name)
            get_linux_used_space(mount_path, computer_name)
            get_linux_docker(mount_path, computer_name)
            get_linux_browsing_history(mount_path, computer_name)
            get_linux_browsing_data(mount_path, computer_name)
            get_linux_crontab(mount_path, computer_name)
            get_linux_admin_panel(mount_path, computer_name)
            get_linux_logs(mount_path, computer_name)
            get_files_of_interest(mount_path, computer_name, threads_number, platform)
            find_potential_db_leaks(computer_name, mount_path)
            get_instant_messaging(computer_name, mount_path, args.dpapi_masterkey_file)
            get_ia_apps(mount_path, computer_name)
        elif platform == "Windows":
            computer_name = get_windows_machine_name(mount_path)
            if image_path and not is_bitlocker_mount:
                get_mft(computer_name, image_path, byte_offset)
            elif image_path and is_bitlocker_mount:
                print(yellow("[!] Skipping MFT extraction: byte offset isn't meaningful on a decrypted BitLocker volume."))
            get_windows_info(mount_path, computer_name)
            get_windows_network_info(mount_path, computer_name)
            get_windows_users(mount_path, computer_name)
            get_windows_groups(mount_path, computer_name)
            get_startup_services(mount_path, computer_name)
            get_windows_firewall_rules(mount_path, computer_name)
            get_windows_installed_roles(mount_path, computer_name)
            get_windows_installed_programs(mount_path, computer_name)
            get_windows_executed_programs(mount_path, computer_name)
            get_windows_scheduled_tasks(mount_path, computer_name)
            get_windows_full_registry(mount_path, computer_name)
            get_windows_credentials(mount_path, computer_name, args.dpapi_masterkey_file)
            get_windows_RCT(mount_path, computer_name)
            get_windows_rct_connections(mount_path, computer_name)
            get_windows_browsing_history(mount_path, computer_name)
            get_windows_browsing_data(mount_path, computer_name, args.dpapi_masterkey_file)
            get_windows_browsing_hindsight(computer_name, mount_path)
            hayabusa_evtx(mount_path, computer_name)
            get_windows_connections(mount_path, computer_name)
            get_files_of_interest(mount_path, computer_name, threads_number, platform)
            find_potential_db_leaks(computer_name, mount_path)
            get_instant_messaging(computer_name, mount_path, args.dpapi_masterkey_file)
            get_windows_docker(mount_path, computer_name)
            get_gaming_platforms(mount_path, computer_name)
            get_ia_apps(mount_path, computer_name)
        elif platform == "macOS":
            mac_root = os.path.join(mount_path, 'root')
            mac_private = os.path.join(mount_path, 'private-dir')
            if not mac_root.endswith('/'):
                mac_root += '/'
            if not mac_private.endswith('/'):
                mac_private += '/'
            computer_name = get_mac_system_info(mac_root, mac_private, "Unknown")
            get_mac_network_info(mac_root, mac_private, computer_name)
            get_mac_user_groups(mac_root, mac_private, computer_name)
            get_mac_installed_apps(mac_root, computer_name)
            get_mac_browsing_history(mac_root, computer_name)
            get_mac_browsing_data(mac_root, computer_name)
            get_mac_browsing_hindsight(computer_name, mac_root)
            get_mac_connections(mac_root, mac_private, computer_name)
            get_files_of_interest(mac_root, computer_name, threads_number, platform)
            find_potential_db_leaks(computer_name, mac_root)
            get_instant_messaging(computer_name, mac_root, args.dpapi_masterkey_file)
            get_ia_apps(mac_root, computer_name)
        else:
            print(yellow("[!] Unknown OS"))
            if automate:
                run_search = "yes"
                print(yellow(f"[!] --automate: unknown OS, running file search on {mount_path} anyway."))
            else:
                run_search = input(f"The mouting point isn't a filesystem, but do you can launch some files of research on the {mount_path} directory ? It could be quite long? (yes/no): ").strip().lower()
            if run_search == "yes":
                computer_name = "Unknown"
                get_files_of_interest(mount_path, computer_name, threads_number, platform="Unknown")
                get_browsing_history(mount_path, computer_name)
                get_browsing_data(computer_name, mount_path)
                find_potential_db_leaks(computer_name, mount_path)
                get_instant_messaging(computer_name, mount_path, args.dpapi_masterkey_file)

            else:
                print("Script is going to exit.")
                sys.exit(0)

        # Indexing (Logstash) — see index_results(): only Linux/Windows have a conf.
        if automate:
            if tag:
                index_results(platform, tag)
            else:
                print(yellow("[!] --automate set but no --tag provided, skipping indexing"))
        else:
            do_index = input("Do you want to index this case into Logstash? (y/n): ").strip().lower()
            if do_index in ("y", "yes"):
                default_tag = tag or os.path.basename(os.path.normpath(result_folder))
                entered_tag = input(f"Enter the tag to use for indexing [{default_tag}]: ").strip()
                index_results(platform, entered_tag or default_tag)


    else:
        print("Folder " + mount_path + " doesn't exist.")
else:
    usage()

# Fermer le descripteur de fichier global après utilisation
if original_cwd_fd is not None:
    os.close(original_cwd_fd)
