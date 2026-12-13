#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define BUTTON_GPIO 1
#define DEBUG_LED_GPIO 2
#define DEBUG_LED_ENABLED
#define BUTTON_ACTIVE_HIGH 1
#define BUTTON_PULSE_MS 500
#define GPIO_MODE_INPUT 0
#define GPIO_MODE_OUTPUT 1
#define ESP_OK 0
#define TAG "test"
#define LOG_E(...) ((void)0)
typedef int esp_err_t;
struct ble_npl_event { int unused; };
static struct ble_npl_event receipt_button_event;
static bool button_busy, event_queued;
static int button_timer, timer_result, timer_starts, direction, led;
static void gpio_set_direction(int pin, int mode) { assert(pin == BUTTON_GPIO); direction = mode; }
static void gpio_set_level(int pin, int value) { if (pin == DEBUG_LED_GPIO) led = value; }
static esp_err_t esp_timer_start_once(int timer, uint64_t duration) {
    (void)timer; assert(duration == BUTTON_PULSE_MS * 1000); timer_starts++; return timer_result;
}
static void *nimble_port_get_dflt_eventq(void) { return NULL; }
static void ble_npl_eventq_put(void *queue, struct ble_npl_event *event) {
    (void)queue; assert(event == &receipt_button_event); assert(!event_queued); event_queued = true;
}
#include "button_under_test.inc"

static void dispatch_completion(void) {
    assert(event_queued); event_queued = false; receipt_button_complete(&receipt_button_event);
}

int main(void) {
    // A timer can preempt the host immediately after starting the pulse, even
    // before the host returns. Only the completion event releases the busy flag.
    assert(press_remote_button());
    button_timer_callback(NULL);
    assert(direction == GPIO_MODE_INPUT && led == 0);
    assert(button_busy && !press_remote_button() && timer_starts == 1);
    dispatch_completion();

    // A normal command can be followed by another command only after its
    // completion event. It must not inherit the old pulse's completion.
    assert(press_remote_button());
    button_timer_callback(NULL);
    assert(!press_remote_button());
    dispatch_completion();
    assert(press_remote_button());
    button_timer_callback(NULL); dispatch_completion();

    // Failure to arm the release timer must restore both hardware outputs.
    timer_result = 1;
    assert(!press_remote_button());
    assert(direction == GPIO_MODE_INPUT && led == 0 && !button_busy && !event_queued);
    puts("button timer interleavings: passed");
    return 0;
}
