/**
 * @file device_scanner.c
 * @author SameerAlSahab (sameeralsahab54@gmail.com)
 * @date 2026-12-20
 * @copyright Copyright (c) 2026
 *
 * @brief Builds a complete list of what is in the air: every access point
 *        (all channels, no fixed cap) and every station (client) heard while
 *        sweeping the band in promiscuous mode.
 *
 * Why a task: esp_wifi_scan_start() blocks for seconds and the web server is a
 * single task, so scanning inside a handler froze the whole UI. Here the scan
 * runs in its own task and handlers only read the last snapshot.
 */

#include "device_scanner.h"

#include <stdlib.h>
#include <string.h>

#define LOG_LOCAL_LEVEL ESP_LOG_INFO
#include "esp_log.h"
#include "esp_err.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#include "attack.h"
#include "wifi_controller.h"

static const char *TAG = "device_scanner";

#define DS_FIRST_CHANNEL   1
#define DS_LAST_CHANNEL    13
#define DS_DWELL_MS        120      /* time spent listening on each channel */
#define DS_TASK_STACK      4096
#define DS_TASK_PRIO       4

/* Published snapshot, guarded by s_lock. */
static wifi_ap_record_t *s_aps = NULL;
static uint16_t s_ap_count = 0;
static uint16_t s_ap_generation = 0;
static station_record_t s_stations[DS_MAX_STATIONS];
static uint16_t s_station_count = 0;

/* Staging area for one sweep, only touched by the scanner task and the
 * promiscuous callback (which runs in the Wi-Fi task while the sweep is on). */
static station_record_t s_stage[DS_MAX_STATIONS];
static uint16_t s_stage_count = 0;

static uint8_t s_own_mac[2][6];
static volatile bool s_scanning = false;
static bool s_want_stations = false;

static SemaphoreHandle_t s_lock = NULL;
static SemaphoreHandle_t s_cmd = NULL;
static TaskHandle_t s_task = NULL;

/* ─────────────────────────── station capture ───────────────────────────── */

static bool mac_is_group(const uint8_t *mac)
{
    return (mac[0] & 0x01) != 0;
}

static bool mac_is_ours(const uint8_t *mac)
{
    for (int i = 0; i < 2; i++) {
        if (memcmp(mac, s_own_mac[i], 6) == 0) return true;
    }
    return false;
}

static void stage_add(const uint8_t *mac, const uint8_t *bssid, int8_t rssi, uint8_t channel)
{
    if (mac_is_group(mac) || mac_is_ours(mac)) return;
    if (mac[0] == 0 && mac[1] == 0 && mac[2] == 0 && mac[3] == 0 && mac[4] == 0 && mac[5] == 0) return;

    for (int i = 0; i < s_stage_count; i++) {
        if (memcmp(s_stage[i].mac, mac, 6) == 0) {
            s_stage[i].rssi = rssi;
            s_stage[i].channel = channel;
            if (bssid != NULL) memcpy(s_stage[i].bssid, bssid, 6);
            return;
        }
    }

    if (s_stage_count >= DS_MAX_STATIONS) return;

    station_record_t *rec = &s_stage[s_stage_count++];
    memset(rec, 0, sizeof(*rec));
    memcpy(rec->mac, mac, 6);
    if (bssid != NULL) memcpy(rec->bssid, bssid, 6);
    rec->rssi = rssi;
    rec->channel = channel;
}

static void ds_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA) return;

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *) buf;
    if (pkt->rx_ctrl.sig_len < 24) return;

    const uint8_t *frame = pkt->payload;
    uint8_t fc0 = frame[0];
    uint8_t fc1 = frame[1];
    uint8_t ftype = (fc0 >> 2) & 0x03;
    uint8_t subtype = (fc0 >> 4) & 0x0F;

    const uint8_t *addr1 = frame + 4;
    const uint8_t *addr2 = frame + 10;

    int8_t rssi = pkt->rx_ctrl.rssi;
    uint8_t channel = pkt->rx_ctrl.channel;

    if (ftype == 0) {
        /* Management: beacons and probe responses come from APs, not stations. */
        if (subtype == 8 || subtype == 5) return;
        /* Association requests are addressed to the AP they join. */
        const uint8_t *bssid = (subtype == 0 || subtype == 2) ? addr1 : NULL;
        stage_add(addr2, bssid, rssi, channel);
        return;
    }

    if (ftype == 2) {
        /* Data: the ToDS/FromDS bits say which address is the station. */
        bool to_ds = (fc1 & 0x01) != 0;
        bool from_ds = (fc1 & 0x02) != 0;
        if (to_ds && !from_ds) {
            stage_add(addr2, addr1, rssi, channel);
        } else if (!to_ds && from_ds) {
            stage_add(addr1, addr2, rssi, channel);
        } else if (!to_ds && !from_ds) {
            stage_add(addr2, NULL, rssi, channel);
        }
    }
}

static void ds_sweep_stations(void)
{
    s_stage_count = 0;
    memset(s_stage, 0, sizeof(s_stage));

    wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA
    };
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&ds_rx_cb);
    if (esp_wifi_set_promiscuous(true) != ESP_OK) {
        ESP_LOGW(TAG, "Could not enter promiscuous mode, station sweep skipped");
        return;
    }

    for (uint8_t channel = DS_FIRST_CHANNEL; channel <= DS_LAST_CHANNEL; channel++) {
        if (esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE) != ESP_OK) continue;
        vTaskDelay(pdMS_TO_TICKS(DS_DWELL_MS));
    }

    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);

    /* Publish under the lock so readers never see a half-written table. */
    device_scanner_lock();
    memcpy(s_stations, s_stage, sizeof(s_stations));
    s_station_count = s_stage_count;
    device_scanner_unlock();

    ESP_LOGI(TAG, "Station sweep: %u device(s)", s_stage_count);
}

/* ───────────────────────────── AP scan ─────────────────────────────────── */

static void ds_scan_aps(void)
{
    wifi_scan_config_t scan_config = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,                          /* 0 = every channel */
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .show_hidden = true
    };

    esp_err_t err = esp_wifi_scan_start(&scan_config, true);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Scan did not start: %s", esp_err_to_name(err));
        return;
    }

    uint16_t found = 0;
    if (esp_wifi_scan_get_ap_num(&found) != ESP_OK) {
        ESP_LOGW(TAG, "Could not read scan result count");
        return;
    }

    if (found == 0) {
        device_scanner_lock();
        free(s_aps);
        s_aps = NULL;
        s_ap_count = 0;
        s_ap_generation++;
        device_scanner_unlock();
        ESP_LOGI(TAG, "Scan found no APs");
        return;
    }

    /* Allocate for everything the driver found: the old fixed array silently
     * dropped every AP past its cap. */
    uint16_t wanted = found > DS_MAX_APS ? DS_MAX_APS : found;
    wifi_ap_record_t *records = (wifi_ap_record_t *) malloc(wanted * sizeof(wifi_ap_record_t));
    if (records == NULL) {
        ESP_LOGE(TAG, "Out of memory for %u AP records", wanted);
        return;
    }

    uint16_t got = wanted;
    err = esp_wifi_scan_get_ap_records(&got, records);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not read scan records: %s", esp_err_to_name(err));
        free(records);
        return;
    }

    device_scanner_lock();
    free(s_aps);
    s_aps = records;
    s_ap_count = got;
    s_ap_generation++;
    device_scanner_unlock();

    ESP_LOGI(TAG, "Scan: %u AP(s) in the air, %u kept", found, got);
}

/* ─────────────────────────────── task ──────────────────────────────────── */

static void device_scanner_task(void *arg)
{
    (void) arg;

    while (1) {
        if (xSemaphoreTake(s_cmd, portMAX_DELAY) != pdTRUE) continue;

        /* A running attack owns the radio; do not fight it for the channel. */
        if (attack_get_status()->state == RUNNING) {
            ESP_LOGW(TAG, "Attack running, scan request ignored");
            s_scanning = false;
            continue;
        }

        s_scanning = true;

        ds_scan_aps();

        if (s_want_stations) {
            ds_sweep_stations();
        }

        /* The sweep walks the radio across every channel; put it back. */
        wifictl_mgmt_ap_restore_channel();

        s_scanning = false;
    }
}

/* ───────────────────────────── public API ──────────────────────────────── */

void device_scanner_init(void)
{
    if (s_task != NULL) return;

    s_lock = xSemaphoreCreateMutex();
    s_cmd = xSemaphoreCreateBinary();
    if (s_lock == NULL || s_cmd == NULL) {
        ESP_LOGE(TAG, "Could not create synchronisation primitives");
        return;
    }

    wifictl_get_ap_mac(s_own_mac[0]);
    wifictl_get_sta_mac(s_own_mac[1]);

    xTaskCreate(device_scanner_task, "device_scanner", DS_TASK_STACK, NULL, DS_TASK_PRIO, &s_task);
    ESP_LOGI(TAG, "Device scanner ready");
}

bool device_scanner_scan_async(bool with_stations)
{
    if (s_cmd == NULL) return false;
    if (s_scanning) return false;

    s_want_stations = with_stations;
    return xSemaphoreGive(s_cmd) == pdTRUE;
}

bool device_scanner_is_scanning(void)
{
    return s_scanning;
}

uint16_t device_scanner_ap_count(void)
{
    return s_ap_count;
}

uint16_t device_scanner_ap_generation(void)
{
    return s_ap_generation;
}

uint16_t device_scanner_station_count(void)
{
    return s_station_count;
}

void device_scanner_lock(void)
{
    if (s_lock != NULL) xSemaphoreTake(s_lock, portMAX_DELAY);
}

void device_scanner_unlock(void)
{
    if (s_lock != NULL) xSemaphoreGive(s_lock);
}

const wifi_ap_record_t *device_scanner_aps(void)
{
    return s_aps;
}

const station_record_t *device_scanner_stations(void)
{
    return s_stations;
}
