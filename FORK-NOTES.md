# Fork notes

This repository is a personal working fork of
[SameerAlSahab/Hydra-ESP](https://github.com/SameerAlSahab/Hydra-ESP), made to
improve the firmware and try the changes on real hardware.

- Forked at upstream commit `e12ed4b` ("readme(feat): add download count", 2026-10-27).
- Licence: **GPL-3.0**, unchanged (see `LICENSE`). All original copyright
  notices, `@author` tags, `CITATION.cff` and the upstream README are kept as-is.
  Binaries built from this fork are GPL-3.0 too, and the source stays available.
- Upstream asks that pull requests, issues and review comments be written by the
  person submitting them, not by an AI assistant (`AGENTS.md`, `CONTRIBUTING.md`).
  Same rule here.

## Build (verified on a clean machine)

Toolchain: **ESP-IDF v5.3.1** (the version upstream CI pins), target `esp32`
(Xtensa LX6 dual core, i.e. DevKit V1 / WROOM-32).

```bash
git clone -b v5.3.1 --depth 1 --recursive --shallow-submodules https://github.com/espressif/esp-idf.git
cd esp-idf && ./install.sh esp32 && . ./export.sh
cd .. && git clone https://github.com/masarroute/Hydra-ESP.git && cd Hydra-ESP
idf.py set-target esp32        # first build only
idf.py build
```

`idf.py set-target esp32` is only needed the first time; after that `idf.py build`
is enough. The SPIFFS web UI image is built as part of the normal build because
`components/webserver/CMakeLists.txt` calls
`spiffs_create_partition_image(storage "../../data" FLASH_IN_PROJECT)`.

## Flash

```bash
idf.py -p /dev/ttyUSB0 flash monitor
```

One command writes bootloader, partition table, app and the `storage.bin` SPIFFS
image. On Windows the port is `COM5`-style, on macOS `/dev/tty.usbserial-*` or
`/dev/cu.wchusbserial*`. If the board has no auto-reset circuit, hold **BOOT**
while plugging in, or hold BOOT and tap EN before `flash`.

After flashing, join the `hydra` AP (default password `notforfun`) and open
<http://192.168.4.1>.

## Weak points worth fixing first

Read from the code, nothing changed yet.

**Connection drops**

1. `main/wifi/attack_method.c: timer_send_deauth_frame()` sets the channel with
   `esp_wifi_set_channel()` and **returns without sending the frame when that
   fails**. With the management AP up the call fails, so broadcast deauth, and
   `ATTACK_DOS_METHOD_ROGUE_AP` (which never stops the AP), silently transmit
   nothing.
2. `components/wifi_controller/wifi_controller.c: wifictl_mgmt_ap_stop()` is just
   `esp_wifi_set_mode(WIFI_MODE_STA)`. Every radio-exclusive attack therefore
   removes the AP and its DHCP server; evil twin / `restore_management_system()`
   goes further and does `esp_wifi_stop()` + `esp_wifi_start()` +
   `webserver_stop()` + `webserver_run()`. The browser loses the link and has to
   re-associate and re-DHCP.
3. `wifi_event_handler()` in the same file is empty: no disconnect handling, no
   channel-change handling, nothing that reports or recovers AP state.
4. `components/wifi_controller/sniffer.c: wifictl_sniffer_start()` calls
   `esp_wifi_deauth_sta(0)` before sniffing, which kicks every client off the AP
   at the moment a handshake capture starts.

**Commands locking up**

5. The web server is a single task: `HTTPD_DEFAULT_CONFIG()` gives 7 sockets,
   `lru_purge_enable` is false, and handlers run one at a time. `/ap-list` runs a
   full scan inside the handler (seconds), `/status` streams the whole capture
   buffer, and evil twin stops the server outright. A half-open socket left by a
   dropped AP is never purged, so once the socket table fills, new requests are
   refused until reboot.
6. Attack start runs on the **default event loop task** (2304-byte stack in this
   `sdkconfig`): `main/main/attack.c: attack_request_handler()` calls into
   `attack_*_start()` synchronously, including `esp_wifi_stop()`,
   `httpd_stop()`/`httpd_start()` and `xTaskCreate`. Everything else queued on
   that loop (Wi-Fi events, IP events, `/reset`) waits behind it.
7. `attack_timeout()` runs in the **esp_timer task** and calls
   `restore_management_system()`, i.e. stops Wi-Fi, stops the HTTP server and
   starts a new one from a timer callback.
8. `attack_append_status_content()` reallocs on every captured frame from the
   event handler, with no size cap: heap churn and fragmentation during a
   capture.

**Correctness and safety**

9. `/log` POST in `components/webserver/webserver.c` reads `req->content_len`
   bytes into a 2048-byte stack buffer. The DNS task in `attack_eviltwin.c`
   writes the answer past `len` inside a 512-byte buffer. `/detector/status` and
   `/evil-twin-status` `strcat` into fixed 1024-byte buffers.
10. No authentication or CSRF protection on the web UI: anyone who joins the AP
    can launch attacks, download captured passwords and rewrite the AP settings.
11. `main/wifi/attack_probe.c: channel_hop_task()` loops `while (1)` with no exit
    flag and hops every 200 ms, so it keeps fighting any other component that
    needs a fixed channel until the task is deleted.
