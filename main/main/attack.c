/**
 * @file attack.c
 * @author risinek (risinek@gmail.com), SameerAlSahab (sameeralsahab54@gmail.com)
 * @date 8-5-2026
 * @copyright Copyright (c) 2026
 *
 * @brief Implements the central attack wrapper and lifecycle management.
 * Handles attack requests, timeouts, and status updates for all modules.
 */

#include "attack.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define LOG_LOCAL_LEVEL ESP_LOG_VERBOSE
#include "esp_log.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_timer.h"
#include "driver/gpio.h"

#include "webserver.h"
#include "wifi_controller.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"

#include "attack_probe.h"
#include "attack_eviltwin.h"
#include "bt_payload_attack.h"
#include "management_helper.h"
#include "attack_pmkid.h"
#include "attack_handshake.h"
#include "attack_dos.h"
#include "attack_method.h"
#include "attack_beacon_spam.h"
#include "attack_bt_spam.h"
#include "hydra_ssd1306_display.h"

#define ATTACK_STATUS_LED_GPIO 2
#define ATTACK_LED_PULSE_MS   20

static const char* TAG = "attack";
static attack_status_t attack_status = { .state = READY, .type = -1, .content_size = 0, .content = NULL };
static esp_timer_handle_t attack_timeout_handle;
static bool led_initialized = false;

static void attack_led_init(void) {
    if (!led_initialized) {
        gpio_config_t io_conf = {
            .pin_bit_mask = (1ULL << ATTACK_STATUS_LED_GPIO),
            .mode = GPIO_MODE_OUTPUT,
            .pull_up_en = GPIO_PULLUP_DISABLE,
            .pull_down_en = GPIO_PULLDOWN_DISABLE,
            .intr_type = GPIO_INTR_DISABLE
        };
        gpio_config(&io_conf);
        led_initialized = true;
    }
}

static void attack_set_led(bool state) {
    attack_led_init();
    gpio_set_level(ATTACK_STATUS_LED_GPIO, state ? 1 : 0);
}

/* ── activity LED ──────────────────────────────────────────────────────────
 * GPIO2 stays the status LED (solid while an attack runs). Every packet that
 * the tool sends or captures calls attack_led_packet_pulse(); a 20 ms timer
 * turns it back off, so the pin has exactly one owner and the Wi-Fi task is
 * never asked to do more than set a flag.
 */
static esp_timer_handle_t led_activity_timer = NULL;
static volatile uint32_t  led_last_packet_ms = 0;
static bool               led_pulse_on = false;

static void attack_led_activity_tick(void *arg)
{
    (void) arg;
    if (!led_pulse_on) return;

    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
    if (now - led_last_packet_ms >= ATTACK_LED_PULSE_MS) {
        led_pulse_on = false;
        attack_set_led(false);
    }
}

void attack_led_packet_pulse(void)
{
    if (attack_status.state != RUNNING) return;

    led_last_packet_ms = (uint32_t)(esp_timer_get_time() / 1000);
    if (!led_pulse_on) {
        led_pulse_on = true;
        attack_set_led(true);
    }
}

const attack_status_t *attack_get_status() {
    return &attack_status;
}

void attack_update_status(attack_state_t state) {
    attack_status.state = state;
    if (state == FINISHED || state == TIMEOUT) {
        if (esp_timer_is_active(attack_timeout_handle)) {
            esp_timer_stop(attack_timeout_handle);
        }
        hydra_display_set_attack_timeout(0);
        led_pulse_on = false;
        attack_set_led(false);
        if (led_activity_timer != NULL && esp_timer_is_active(led_activity_timer)) {
            esp_timer_stop(led_activity_timer);
        }
    }
}

void attack_append_status_content(uint8_t *buffer, unsigned size){
    if(size == 0) return;
    char *reallocated_content = realloc(attack_status.content, attack_status.content_size + size);
    if(reallocated_content == NULL) return;
    memcpy(&reallocated_content[attack_status.content_size], buffer, size);
    attack_status.content = reallocated_content;
    attack_status.content_size += size;
}

char *attack_alloc_result_content(unsigned size) {
    attack_status.content_size = size;
    attack_status.content = (char *) malloc(size);
    return attack_status.content;
}


static void attack_do_timeout(void){
    ESP_LOGD(TAG, "Attack timed out");
    attack_update_status(TIMEOUT);
    attack_set_led(false);

    switch(attack_status.type) {
        case ATTACK_TYPE_PMKID:
            attack_pmkid_stop();
            break;
        case ATTACK_TYPE_HANDSHAKE:
            attack_handshake_stop();
            break;
        case ATTACK_TYPE_DOS:
            attack_dos_stop();
            break;
        case ATTACK_TYPE_BEACON_SPAM:
            attack_beacon_spam_stop();
            break;
        case ATTACK_TYPE_PROBE:
            attack_probe_stop();
            wifictl_mgmt_ap_restore_channel();
            break;
        case ATTACK_TYPE_EVIL_TWIN:
            restore_management_system();
            break;
        case ATTACK_TYPE_BT_SPAM:
            ESP_LOGI(TAG, "Abort BT SPAM attack...");
            attack_bt_spam_stop();
            break;
        case ATTACK_TYPE_CLONE:
            attack_method_super_clone_stop();
            wifictl_mgmt_ap_restore_channel();
            wifictl_restore_ap_mac();
            break;
        case ATTACK_TYPE_BT_PAYLOAD:
            bt_payload_attack_stop();
            break;
        case ATTACK_TYPE_STATION_DEAUTH:
            attack_method_deauth_station_stop();
            wifictl_mgmt_ap_restore_channel();
            break;
        default:
            ESP_LOGE(TAG, "Unknown attack type. Cleanup skipped.");
    }
}


static void attack_do_start(attack_request_t *attack_request) {

    bool needs_ap = (attack_request->type != ATTACK_TYPE_STATION_DEAUTH) &&
    (attack_request->type != ATTACK_TYPE_BEACON_SPAM) &&
    (attack_request->type != ATTACK_TYPE_BT_SPAM) &&
    (attack_request->type != ATTACK_TYPE_PROBE) &&
    (attack_request->type != ATTACK_TYPE_BT_PAYLOAD);

    if (needs_ap) {
        if (attack_request->ap_count == 0 || attack_request->ap_count > MAX_ATTACK_TARGETS) {
            ESP_LOGE(TAG, "Invalid ap_count: %d", attack_request->ap_count);
            return;
        }
    }

    attack_config_t attack_config = {
        .type         = attack_request->type,
        .method       = attack_request->method,
        .timeout      = attack_request->timeout,
        .target_count = 0
    };

    for (int i = 0; i < attack_request->ap_count; i++) {
        const wifi_ap_record_t *rec = wifictl_get_ap_record(attack_request->ap_record_ids[i]);
        if (rec != NULL) {
            attack_config.ap_records[attack_config.target_count++] = rec;
        }
    }

    attack_status.state = RUNNING;
    attack_status.type  = attack_config.type;
    led_pulse_on = true;
    attack_set_led(true);
    if (led_activity_timer != NULL && !esp_timer_is_active(led_activity_timer)) {
        esp_timer_start_periodic(led_activity_timer, ATTACK_LED_PULSE_MS * 1000);
    }

    if ((attack_config.timeout > 0) && (attack_config.type != ATTACK_TYPE_BT_SPAM) && (attack_config.type != ATTACK_TYPE_EVIL_TWIN)) {
        ESP_ERROR_CHECK(esp_timer_start_once(attack_timeout_handle, (uint64_t)attack_config.timeout * 1000000));
    }

    hydra_display_set_attack_timeout(attack_config.timeout > 0 ? attack_config.timeout : 0);


    switch (attack_config.type) {
        case ATTACK_TYPE_PMKID:
            attack_pmkid_start(&attack_config);
            break;
        case ATTACK_TYPE_HANDSHAKE:
            attack_handshake_start(&attack_config);
            break;
        case ATTACK_TYPE_DOS:
            attack_dos_start(&attack_config);
            break;
        case ATTACK_TYPE_BEACON_SPAM: {
            uint8_t spam_count = attack_config.method;                    // byte 1 = count
            beacon_spam_mode_t mode = (beacon_spam_mode_t)attack_request->ap_count; // byte 4 = mode (repurposed)
            attack_beacon_spam_start(spam_count, mode);
            break;
        }
        case ATTACK_TYPE_PROBE:
            /* Ghost mode hops the radio itself; the AP stays configured and
             * follows it instead of being torn down. */
            attack_probe_start(&attack_config);
            break;
        case ATTACK_TYPE_EVIL_TWIN:
            attack_method_evil_twin(attack_config.ap_records[0]);
            break;
        case ATTACK_TYPE_BT_SPAM: {

            // Initialize BLE spam system
            attack_bt_spam_init();

            // Convert method into device type
            // Valid range: 1-25
            int total_targets = 25;
            int selected_type = (attack_config.method % total_targets) + 1;

            // New config structure
            bt_spam_config_t cfg = {
                .device_type = selected_type,

                // Legacy field (unused now)
                .delay_seconds = 0,

                // Extra delay between bursts
                // 0 = maximum speed
                // 10-20 = stable fast mode
                // 50+ = slower
                .delay_ms = 10,

                // Reserved currently
                .adv_type = 2
            };

            attack_bt_spam_start(&cfg);

            break;
        }
        case ATTACK_TYPE_CLONE:
            if (attack_config.target_count > 0 && attack_config.ap_records[0] != NULL) {
                wifictl_mgmt_ap_move_to_channel(attack_config.ap_records[0]->primary);
                attack_method_super_clone(attack_config.ap_records[0]);
            } else {
                attack_update_status(FINISHED);
                attack_set_led(false);
            }
            break;
        case ATTACK_TYPE_STATION_DEAUTH:
            /* Unicast deauth aimed at one client: the radio has to sit on the
             * channel that client was last heard on. */
            wifictl_mgmt_ap_move_to_channel(attack_request->station_channel);
            attack_method_deauth_station_start(attack_request->station_bssid,
                                               attack_request->station_mac);
            break;
        case ATTACK_TYPE_BT_PAYLOAD:
            bt_payload_attack_init();
            bt_payload_attack_start(attack_config.method > 0 ? attack_config.method : 1);
            break;
        default:
            ESP_LOGE(TAG, "Unknown attack type request.");
            attack_set_led(false);
    }
}


static void attack_do_reset(void) {
    if(attack_status.content){
        free(attack_status.content);
        attack_status.content = NULL;
    }
    attack_status.content_size = 0;
    attack_status.type = -1;
    attack_status.state = READY;
    hydra_display_set_attack_timeout(0);
    attack_set_led(false);
}

/* ─────────────────────── worker task and command queue ─────────────────────
 * Attack start/stop used to run inside the default event loop task (and, for
 * the timeout, inside the esp_timer task). Those call esp_wifi_stop(),
 * httpd_stop()/httpd_start() and xTaskCreate, which stalled every other event
 * and made the board look frozen while a job was starting. Now the event
 * handlers and the timer only enqueue a command; a dedicated task runs it.
 */
typedef enum {
    ATTACK_CMD_START,
    ATTACK_CMD_RESET,
    ATTACK_CMD_TIMEOUT
} attack_cmd_t;

typedef struct {
    attack_cmd_t cmd;
    attack_request_t request;
} attack_msg_t;

#define ATTACK_QUEUE_LEN    4
#define ATTACK_TASK_STACK   6144
#define ATTACK_TASK_PRIO    5

static QueueHandle_t attack_queue = NULL;

static void attack_worker_task(void *arg)
{
    (void) arg;
    attack_msg_t msg;

    while (1) {
        if (xQueueReceive(attack_queue, &msg, portMAX_DELAY) != pdTRUE) continue;

        switch (msg.cmd) {
            case ATTACK_CMD_START:
                attack_do_start(&msg.request);
                break;
            case ATTACK_CMD_RESET:
                attack_do_reset();
                break;
            case ATTACK_CMD_TIMEOUT:
                attack_do_timeout();
                break;
            default:
                ESP_LOGE(TAG, "Unknown attack command %d", msg.cmd);
                break;
        }
    }
}

static void attack_post(attack_cmd_t cmd, const attack_request_t *request)
{
    attack_msg_t msg = { .cmd = cmd };
    if (request != NULL) {
        msg.request = *request;
    }
    if (xQueueSend(attack_queue, &msg, 0) != pdTRUE) {
        ESP_LOGW(TAG, "Attack queue full, command %d dropped", cmd);
    }
}

static void attack_timeout(void *arg)
{
    /* esp_timer context: queue it, never do the work here. */
    (void) arg;
    attack_post(ATTACK_CMD_TIMEOUT, NULL);
}

static void attack_request_handler(void *args, esp_event_base_t event_base, int32_t event_id, void *event_data)
{
    attack_post(ATTACK_CMD_START, (const attack_request_t *) event_data);
}

static void attack_reset_handler(void *args, esp_event_base_t event_base, int32_t event_id, void *event_data)
{
    attack_post(ATTACK_CMD_RESET, NULL);
}

void attack_init(){
    const esp_timer_create_args_t attack_timeout_args = { .callback = &attack_timeout };
    ESP_ERROR_CHECK(esp_timer_create(&attack_timeout_args, &attack_timeout_handle));

    const esp_timer_create_args_t led_timer_args = { .callback = &attack_led_activity_tick, .name = "led_activity" };
    ESP_ERROR_CHECK(esp_timer_create(&led_timer_args, &led_activity_timer));

    attack_queue = xQueueCreate(ATTACK_QUEUE_LEN, sizeof(attack_msg_t));
    if (attack_queue == NULL) {
        ESP_LOGE(TAG, "Could not create attack queue");
        return;
    }
    xTaskCreate(attack_worker_task, "attack_worker", ATTACK_TASK_STACK, NULL, ATTACK_TASK_PRIO, NULL);

    ESP_ERROR_CHECK(esp_event_handler_register(WEBSERVER_EVENTS, WEBSERVER_EVENT_ATTACK_REQUEST, &attack_request_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(WEBSERVER_EVENTS, WEBSERVER_EVENT_ATTACK_RESET, &attack_reset_handler, NULL));
}
