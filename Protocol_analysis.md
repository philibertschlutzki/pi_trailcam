Hier ist die **technisch vollständige und präzise Protokollspezifikation** für die KJK/Artemis Wildkamera-Kommunikation.

Dieses Dokument dient als "Single Source of Truth" für die Implementierung eines Clients.

---

# Protokoll-Spezifikation: KJK/Artemis Wildkamera Interface v1.0

## 1. Architektur-Übersicht

Die Kommunikation erfolgt über ein proprietäres Stack-Modell auf UDP-Basis:

1. **Physisch/Link:** Wi-Fi (Credentials via BLE).
2. **Transport:** **PPPP** (CS2 P2P) – zuverlässige Kanäle mit Index und ACKs.
3. **Applikation:** **ARTEMIS** – Ein verschlüsseltes Command-Response-Protokoll mit JSON-Payloads.

---

## 2. Phase 0: Bluetooth LE (Wake-Up & Credentials)

Bevor eine Wi-Fi-Verbindung möglich ist, muss das WLAN-Modul der Kamera via BLE aktiviert werden.

* **Service UUID:** `00001800-...` (Generic Access) / Custom Service
* **Write Characteristic:** `00000002-0000-1000-8000-00805f9b34fb`
* **Notify Characteristic:** `00000003-0000-1000-8000-00805f9b34fb`

**Ablauf:**

1. **Wake-Up Command:** Client schreibt `0x13 0x57 0x01 0x00 0x00 0x00 0x00 0x00` auf Characteristic `...0002`.
2. **Credentials Empfang:** Kamera sendet via Notify auf `...0003` JSON-Fragmente.
* Zusammengesetztes JSON: `{"ret":0, "ssid":"KJK_XXXX", "bssid":"...", "pwd":"..."}`.



---

## 3. Transport: CS2 "PPPP" über UDP

> **Korrigiert im Dezember 2026.** Frühere Fassungen nannten den falschen AES-Schlüssel und
> deuteten mehrere Paketfelder falsch. Belegt ist diese Fassung durch die Mitschnitte in
> `tests/MITM_Captures/` und die App-Bibliothek `libArLink.so`. Unabhängig davon hat Issue #198
> dieselben Werte an einer verwandten Kamera (TC100) am Gerät bestätigt.

Jedes Datagramm ist `F1 <Typ> <Länge:u16 BE> <Daten>`.

| Typ | Name | Bedeutung | Frühere Fehldeutung |
| --- | --- | --- | --- |
| `0x30` | LAN_SEARCH | Suche der App, UDP-Port 32108 | |
| `0x41` | PUNCH_PKT | Antwort mit Geräte-ID; wird an den Absender zurückgeschickt | |
| `0x42` | P2P_RDY | Verbindung steht, die App antwortet mit ALIVE | "FRAG" |
| `0xD0` | DRW | Zuverlässige Daten | |
| `0xD1` | DRW_ACK | Bestätigung | auch "Magic 1/2" |
| `0xE0` | ALIVE | Keep-Alive, **muss** mit `F1 E1 00 00` beantwortet werden | "ERROR" |
| `0xE1` | ALIVE_ACK | Antwort darauf | |
| `0xF0` | CLOSE | Verbindungsende | |
| `0xF9` | – | Die App schickt dies an Server des Herstellers, nicht an die Kamera | "PRE_LOGIN" |

```
DRW:      F1 D0 <Länge> D1 <Kanal:u8> <Index:u16 BE> <bis 1024 Byte Daten>
DRW_ACK:  F1 D1 <Länge> D1 <Kanal:u8> <Anzahl:u16 BE> <Index:u16 BE> × Anzahl
```

* Jeder Kanal ist je Richtung ein eigener Bytestrom mit eigenem Index ab 0. Nur DRW-Pakete
  zählen den Index hoch. ACKs verbrauchen keinen; eine Lücke blockiert den Kanal.
* Das Feld hinter dem Kanal ist im ACK die **Anzahl** der Einträge, keine Sequenznummer.
* Unbestätigte Pakete werden wiederholt. Wiederholungen erneut bestätigen, aber nur einmal auswerten.
* Nach P2P_RDY sendet die Kamera auf Kanal 0 die drei Bytes `ACK`. Danach folgt der Login.

## 4. Anwendung: ARTEMIS

20 Byte Kopf: `"ARTEMIS\0"`, dann Typ, Sequenz und Länge als u32 **Little-Endian**. Lange
Nachrichten verteilen sich auf mehrere DRW-Pakete; nur das erste enthält den Kopf.

| Kanal | Typ | Inhalt |
| --- | --- | --- |
| 0 | 2 / 3 | Befehl / Antwort, gleiche Sequenznummer |
| 2 | 4 | Videowiedergabe |
| 3 | 5 | Originaldatei (Befehl 1285) |
| 4 | 8 | Vorschaubilder (Befehl 772) |
| 6 | 9 | Ereignisse als Klartext-JSON |

**Befehle** sind `Base64(AES-128-CBC(JSON)) + NUL`, danach eventuell Nullbytes.
Schlüssel `xs38nul7cqf7m1va`, IV aus 16 Nullbytes, JSON mit Nullbytes auf 16 Byte aufgefüllt.

**Medien** haben einen Kopf von 72 Byte, dahinter unverschlüsseltes JPEG:

| Offset | Feld |
| --- | --- |
| 0x20 | Ordnernummer (u16 LE) |
| 0x22 | Dateinummer (u16 LE) |
| 0x24 | Größe (u32 LE) |
| 0x28 | Typ 5: Kopie der letzten 8 Dateibytes; Typ 8: `mediaId` (u32 LE) |
| 0x30 | Typ 5: `mediaId` (u32 LE) |

## 5. Ablauf

| cmdId | Zweck | Felder |
| --- | --- | --- |
| 0 | Login | `usrName`, `password`, `needVideo`, `needAudio`, `utcTime`, `supportHeartBeat` |
| 512 | Geräteinfo | |
| 525 | Heartbeat alle 3 s, ohne Token und Antwort, Sequenz ab `0x10001` | |
| 768 | Medienliste, neueste zuerst | `itemCntPerPage`, `pageNo` (Pflicht) |
| 772 | Vorschaubilder | `thumbnailReqs: [{fileType, dirNum, mediaNum}]` |
| 1285 | Originalfoto | `downloadReqs: [{fileType, dirNum, mediaNum}]` |

* Alle Befehle außer Login und Heartbeat enthalten den `token` aus der Login-Antwort als Zahl.
* Laut Issue #198 verstummt die TC100, wenn der erste Befehl kommt, bevor ein Heartbeat bestätigt
  wurde. Der Client wartet deshalb darauf.
* `utcTime` ist die **lokale** Uhrzeit, als wäre sie UTC. Die Kamera stellt danach ihre Uhr; ohne
  das Feld bleibt die Uhr unverändert (Issue #198). `mediaTime` ist ebenso lokale Zeit.
* Der Download von Originalen (1285) ist in unseren Mitschnitten nicht enthalten. Er stammt aus
  der App-Bibliothek und ist laut TrailCamHub an einer TC100 geprüft.
