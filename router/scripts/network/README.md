# Network Scripts - gadnet.pl

Narzędzia diagnostyczne i konfiguracyjne dla sieci na Raspberry Pi.

## Przegląd

Ten katalog zawiera skrypty zarządzania konfiguracją sieciową GADNET Zero Trust Router na platformie Raspberry Pi z Alpine Linux i OpenRC.

**Główne funkcje:**
- Diagnostyka usług sieciowych
- Automatyczna naprawa autostartu
- Konfiguracja Access Point
- Zarządzanie DHCP

## Dostępne skrypty

### 🔍 check-network-services.sh

**Cel:** Kompleksowa diagnostyka usług sieciowych

**Użycie:**
```bash
./router/scripts/network/check-network-services.sh
```

**Co sprawdza:**

1. **OpenRC Service Files** (Krok 1)
   - `/etc/init.d/wifi-control` - Usługa WiFi
   - `/etc/init.d/bridge-interfaces` - Usługa mostków
   - `/etc/init.d/gadnet` - Główna aplikacja
   - Uprawnienia wykonywania (+x)

2. **Service Auto-Start** (Krok 2)
   - Czy usługi są włączone w default runlevel
   - `rc-update show default`

3. **Service Status** (Krok 3)
   - Czy usługi są uruchomione
   - `rc-service <service> status`

4. **Physical Network Interfaces** (Krok 4)
   - `eth0` - WAN (Internet)
   - `eth1` - LAN (USB 2.5Gb HAT)
   - `eth2` - LAN (USB HAT #2, opcjonalny)
   - `wlan0` - WiFi AP

5. **Bridge Interfaces** (Krok 5)
   - `br-lan` - LAN bridge
   - `br-isolation` - Isolation network
   - `br-trusted` - Trusted devices
   - `br-iot` - IoT devices
   - IP adresy i członkowie

6. **VLAN Interfaces** (Krok 6)
   - `eth1.10`, `eth1.20`, `eth1.30`, `eth1.99`
   - Tworzone przez aplikację GADNET

7. **Kernel Modules** (Krok 7)
   - `bridge` - Obsługa mostków
   - `8021q` - Obsługa VLAN
   - `brcmfmac` - Driver WiFi Broadcom

8. **Configuration Files** (Krok 8)
   - `/etc/gadnet/network-interfaces.conf`
   - `/etc/gadnet/wifi-control.conf`

**Przykładowy output:**
```
==========================================
GADNET Network Services Diagnostic
==========================================

=== STEP 1: OpenRC Service Files ===

✓ wifi-control service file exists
✓   wifi-control is executable
✓ bridge-interfaces service file exists
✓   bridge-interfaces is executable
⚠ gadnet service file NOT found at /etc/init.d/gadnet
  This is OK if you haven't deployed yet

=== STEP 2: Service Auto-Start (Runlevel) ===

✓ wifi-control is enabled in default runlevel
✓ bridge-interfaces is enabled in default runlevel
⚠ gadnet is NOT enabled in default runlevel

=== SUMMARY ===
PASS: 15
WARN: 3
FAIL: 0

⚠ All critical checks passed, but there are warnings
```

**Kiedy używać:**
- Po rebootcie systemu (weryfikacja autostartu)
- Po instalacji/aktualizacji usług sieciowych
- Podczas troubleshooting problemów sieciowych
- W ramach procedur maintenance

**Exit codes:**
- `0` - Wszystko OK lub tylko warnings
- `1` - Wykryto błędy krytyczne

---

### 🔧 fix-network-autostart.sh

**Cel:** Automatyczna instalacja i konfiguracja usług sieciowych

**Użycie:**
```bash
sudo ./router/scripts/network/fix-network-autostart.sh
```

**⚠️ UWAGA:** Wymaga uprawnień root!

**Co robi:**

1. **Install Service Files** (Krok 1)
   - Kopiuje pliki z `router/system/init.d/` do `/etc/init.d/`
   - `wifi-control`, `bridge-interfaces`, `gadnet`
   - Ustawia uprawnienia wykonywania

2. **Verify Permissions** (Krok 2)
   - Sprawdza czy pliki są executable
   - Waliduje poprawność skryptów OpenRC
   - Naprawia uprawnienia jeśli potrzeba

3. **Enable Services** (Krok 3)
   - Włącza usługi w default runlevel
   - `rc-update add <service> default`

4. **Verify Dependencies** (Krok 4)
   - Sprawdza zależności między usługami
   - Wyświetla kolejność startu

5. **Optional: Start Services** (Krok 5)
   - Pyta czy uruchomić usługi natychmiast
   - `rc-service <service> start`

**Przykładowy output:**
```
==========================================
GADNET Network Auto-Start Fix Script
==========================================

Project root: /opt/gadnet

=== STEP 1: Install Service Files ===

  wifi-control already installed, checking if update needed...
  wifi-control is up to date
✓ Installed wifi-control service

=== STEP 2: Verify File Permissions ===

✓ wifi-control is executable and valid
✓ bridge-interfaces is executable and valid

=== STEP 3: Enable Services in Default Runlevel ===

  Enabling wifi-control in default runlevel...
✓ Enabled wifi-control
✓ bridge-interfaces already enabled

=== OPTIONAL: Start Services Now? ===

Start services now? (y/N) y
  Starting wifi-control...
✓ wifi-control started
  Starting bridge-interfaces...
✓ bridge-interfaces started

=== SUMMARY ===
FIXED:   5 items
SKIPPED: 3 items (already OK)
FAILED:  0 items

✅ All network services are now configured for auto-start!

Next steps:
  1. Reboot to test auto-start: sudo reboot
  2. After reboot, verify: ./router/scripts/network/check-network-services.sh
  3. Check interfaces: ip addr show
  4. Check bridges: brctl show
```

**Kiedy używać:**
- Po fresh install na Raspberry Pi
- Gdy usługi nie startują automatycznie po rebootcie
- Po aktualizacji plików usług
- Gdy `check-network-services.sh` wykrywa błędy

**Bezpieczeństwo:**
- Skrypt NIE nadpisuje istniejących plików jeśli są identyczne
- Używa `cmp -s` do porównania przed aktualizacją
- Zachowuje uprawnienia i właścicieli plików

---

### 📡 setup-ap-control.sh

**Cel:** Konfiguracja WiFi Access Point

**Użycie:**
```bash
sudo ./router/scripts/network/setup-ap-control.sh
```

**Co robi:**
- Konfiguruje wlan0 jako Access Point
- Ustawia SSID i hasło WiFi
- Konfiguruje hostapd
- Integruje z GADNET Zero Trust

**Kiedy używać:**
- Setup początkowy WiFi AP
- Zmiana konfiguracji WiFi
- Troubleshooting WiFi

---

### 🔌 dhcp-hook.sh

**Cel:** Hook dla serwera DHCP

**Użycie:**
```bash
# Wywoływany automatycznie przez dnsmasq
# Nie uruchamiać manualnie
```

**Co robi:**
- Reaguje na eventy DHCP (add, old, del)
- Loguje przydzielane IP
- Może triggerować akcje Zero Trust

**Integracja:**
- Konfigurowany w `/etc/dnsmasq.conf`
- `dhcp-script=/opt/gadnet/scripts/network/dhcp-hook.sh`

---

## Typowe scenariusze użycia

### Scenario 1: Fresh Install

**Problem:** Nowa instalacja na Raspberry Pi, usługi nie startują automatycznie

**Rozwiązanie:**
```bash
# 1. Zainstaluj i włącz usługi
sudo ./router/scripts/network/fix-network-autostart.sh

# 2. Uruchom usługi (gdy prompted, odpowiedz 'y')
# Lub manualnie:
sudo rc-service wifi-control start
sudo rc-service bridge-interfaces start

# 3. Zweryfikuj
./router/scripts/network/check-network-services.sh

# 4. Reboot i sprawdź ponownie
sudo reboot
# ... po rebootcie ...
./router/scripts/network/check-network-services.sh
```

---

### Scenario 2: Usługi nie startują po rebootcie

**Problem:** Po rebootcie interfejsy sieciowe nie są skonfigurowane

**Rozwiązanie:**
```bash
# 1. Diagnostyka - zidentyfikuj problem
./router/scripts/network/check-network-services.sh

# Output pokaże co nie działa, np.:
# ✗ wifi-control is NOT enabled in default runlevel
#   Fix: rc-update add wifi-control default

# 2. Napraw automatycznie
sudo ./router/scripts/network/fix-network-autostart.sh

# 3. Test bez rebootowania
sudo rc-service wifi-control start
sudo rc-service bridge-interfaces start

# 4. Sprawdź interfejsy
ip addr show
brctl show

# 5. Reboot i verify
sudo reboot
```

---

### Scenario 3: Aktualizacja plików usług

**Problem:** Zaktualizowałeś pliki w `router/system/init.d/`, trzeba je zainstalować

**Rozwiązanie:**
```bash
# 1. Reinstaluj pliki usług
sudo ./router/scripts/network/fix-network-autostart.sh

# Output pokaże które pliki zostały zaktualizowane:
# ✓ Updated wifi-control service
#   bridge-interfaces is up to date

# 2. Restart usług
sudo rc-service wifi-control restart
sudo rc-service bridge-interfaces restart

# 3. Verify
./router/scripts/network/check-network-services.sh
```

---

### Scenario 4: Debugging problemów sieciowych

**Problem:** Sieć nie działa, nie wiesz dlaczego

**Rozwiązanie:**
```bash
# 1. Pełna diagnostyka
./router/scripts/network/check-network-services.sh

# 2. Sprawdź logi usług
sudo rc-service wifi-control status
sudo rc-service bridge-interfaces status

# 3. Sprawdź kernel logs
dmesg | grep -i "eth\|wlan\|br-"

# 4. Sprawdź interfejsy manualnie
ip link show
ip addr show
brctl show

# 5. Sprawdź routing
ip route show

# 6. Jeśli wszystko inne zawodzi, reinstaluj
sudo ./router/scripts/network/fix-network-autostart.sh
```

---

## Architektura sieciowa GADNET

### Kolejność startu usług

```
Boot
 ↓
1. modules (kernel modules: bridge, 8021q, brcmfmac)
 ↓
2. networking (eth0 WAN - podstawowa konfiguracja)
 ↓
3. wifi-control (wlan0 UP - Access Point)
 ↓
4. bridge-interfaces (br-lan, br-isolation, br-trusted, br-iot)
 ↓
5. dnsmasq, sshd, chronyd (usługi pomocnicze)
 ↓
6. gadnet (główna aplikacja Zero Trust)
```

### Zależności między usługami

**wifi-control:**
```openrc
need modules net
after networking
before bridge-interfaces
```

**bridge-interfaces:**
```openrc
need wifi-control
after networking
before gadnet
```

**gadnet:**
```openrc
need bridge-interfaces networking
after wifi-control bridge-interfaces
```

### Interfejsy sieciowe

```
Physical:
├── eth0        - WAN (Internet) - DHCP client
├── eth1        - LAN (USB HAT) - Bridge member
├── eth2        - LAN (USB HAT) - Bridge member (optional)
└── wlan0       - WiFi AP - Bridge member

Bridges:
├── br-lan      - Main LAN (192.168.1.1/24)
│   ├── eth1
│   ├── eth2
│   └── wlan0
├── br-isolation- Isolation network (192.168.99.1/24)
├── br-trusted  - Trusted devices (192.168.10.1/24)
└── br-iot      - IoT devices (192.168.20.1/24)

VLANs (created by app):
├── eth1.10     - Guest network
├── eth1.20     - IoT VLAN
├── eth1.30     - Trusted VLAN
└── eth1.99     - Management VLAN
```

---

## Troubleshooting

### Problem: wifi-control fails to start

**Błąd:**
```
✗ wifi-control service is NOT running
  Status: crashed
```

**Rozwiązanie:**
```bash
# 1. Sprawdź czy interfejs WiFi istnieje
ls /sys/class/net/ | grep wl

# Jeśli nie ma:
# - Sprawdź czy WiFi jest włączone w /boot/config.txt
# - Sprawdź rfkill list
# - Sprawdź lsmod | grep brcmfmac

# 2. Sprawdź logi usługi
sudo rc-service wifi-control status
sudo cat /var/log/messages | grep wifi-control

# 3. Uruchom debug mode
sudo rc-service wifi-control start --verbose

# 4. Reinstaluj usługę
sudo ./router/scripts/network/fix-network-autostart.sh
```

---

### Problem: bridge-interfaces has no members

**Błąd:**
```
⚠ br-lan has NO members (eth1/eth2 should be added)
```

**Rozwiązanie:**
```bash
# 1. Sprawdź czy eth1/eth2 istnieją
ip link show eth1
ip link show eth2

# 2. Sprawdź czy USB HAT jest podłączony
lsusb | grep -i ethernet

# 3. Dodaj manualnie
sudo brctl addif br-lan eth1
sudo brctl addif br-lan eth2

# 4. Jeśli pomogło, restart usługi
sudo rc-service bridge-interfaces restart

# 5. Sprawdź
brctl show br-lan
```

---

### Problem: Services not enabled after reboot

**Błąd:**
```
✗ wifi-control is NOT enabled in default runlevel
  Fix: rc-update add wifi-control default
```

**Rozwiązanie:**
```bash
# Opcja 1: Użyj fix script (zalecane)
sudo ./router/scripts/network/fix-network-autostart.sh

# Opcja 2: Manualnie
sudo rc-update add wifi-control default
sudo rc-update add bridge-interfaces default
sudo rc-update add gadnet default

# Verify
rc-update show default | grep -E "wifi|bridge|gadnet"
```

---

## Best Practices

### ✅ DO

- Uruchamiaj `check-network-services.sh` po każdym rebootcie (pierwsze 3 rebooty)
- Używaj `fix-network-autostart.sh` zamiast ręcznej konfiguracji
- Czytaj output skryptów - zawierają pomocne sugestie
- Testuj zmiany przed rebootem: `rc-service <name> restart`
- Dokumentuj niestandardowe konfiguracje

### ❌ DON'T

- Nie edytuj plików w `/etc/init.d/` bezpośrednio - edytuj w `router/system/init.d/` i reinstaluj
- Nie uruchamiaj `fix-network-autostart.sh` bez sudo
- Nie ignoruj błędów z `check-network-services.sh`
- Nie usuwaj plików konfiguracyjnych z `/etc/gadnet/`
- Nie modyfikuj ręcznie runlevel jeśli używasz fix script

---

## Przydatne komendy

```bash
# Status usług OpenRC
rc-service wifi-control status
rc-service bridge-interfaces status
rc-service gadnet status

# Start/Stop/Restart
sudo rc-service wifi-control start
sudo rc-service wifi-control stop
sudo rc-service wifi-control restart

# Lista włączonych usług
rc-update show default

# Włącz/Wyłącz usługę
sudo rc-update add wifi-control default
sudo rc-update del wifi-control default

# Interfejsy sieciowe
ip link show
ip addr show
ip route show

# Mostki
brctl show
brctl show br-lan

# Kernel modules
lsmod | grep -E "bridge|8021q|brcm"

# Logi systemowe
tail -f /var/log/messages
dmesg | grep -i network
```

---

## Dodatkowe zasoby

- [OpenRC Documentation](https://wiki.gentoo.org/wiki/OpenRC)
- [Alpine Linux Networking](https://wiki.alpinelinux.org/wiki/Configure_Networking)
- [Linux Bridge Documentation](https://wiki.linuxfoundation.org/networking/bridge)
- [Main Scripts README](../../../scripts/README.md)

---

**Ostatnia aktualizacja:** 2025-11-23
**Wersja:** 2.0 (po reorganizacji struktury)
