/**
 * @file device_scanner.h
 * @author SameerAlSahab (sameeralsahab54@gmail.com)
 * @date 2026-12-20
 * @copyright Copyright (c) 2026
 *
 * @brief Background scanner that builds a complete picture of the air:
 *        every access point in range and every station (client) seen.
 *
 * The scan runs in its own task. HTTP handlers only read the latest
 * snapshot, so a scan never blocks the web server.
 */

#ifndef DEVICE_SCANNER_H
#define DEVICE_SCANNER_H

#include <stdbool.h>
#include <stdint.h>

#include "esp_wifi_types.h"

/** Maximum access points kept from one scan. */
#define DS_MAX_APS 96

/** Maximum stations kept from one sweep. */
#define DS_MAX_STATIONS 64

/** One station (client device) heard in the air. */
typedef struct {
    uint8_t mac[6];      ///< station MAC
    uint8_t bssid[6];    ///< AP it was talking to, all zero when unknown
    int8_t  rssi;        ///< last seen RSSI in dBm
    uint8_t channel;     ///< channel it was heard on
    uint8_t reserved;
} __attribute__((packed)) station_record_t;

/**
 * @brief Creates the scanner task and its synchronisation primitives.
 *        Call once, after the Wi-Fi driver is initialised.
 */
void device_scanner_init(void);

/**
 * @brief Requests a fresh scan. Returns immediately.
 *
 * @param with_stations also sweep every channel for client devices
 * @return true when the request was queued, false when a scan is already running
 */
bool device_scanner_scan_async(bool with_stations);

/** @brief True while a scan is in progress. */
bool device_scanner_is_scanning(void);

/** @brief Number of APs in the latest snapshot. */
uint16_t device_scanner_ap_count(void);

/** @brief Increments on every finished AP scan, so clients can spot a fresh result. */
uint16_t device_scanner_ap_generation(void);

/** @brief Number of stations in the latest snapshot. */
uint16_t device_scanner_station_count(void);

/**
 * @brief Takes the snapshot lock. Held while reading the snapshot so the
 *        scanner task cannot swap it out mid-response.
 */
void device_scanner_lock(void);

/** @brief Releases the snapshot lock. */
void device_scanner_unlock(void);

/** @brief AP snapshot. Only valid between device_scanner_lock/unlock. */
const wifi_ap_record_t *device_scanner_aps(void);

/** @brief Station snapshot. Only valid between device_scanner_lock/unlock. */
const station_record_t *device_scanner_stations(void);

#endif
