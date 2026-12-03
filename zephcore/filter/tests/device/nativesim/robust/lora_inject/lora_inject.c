/*
 * SPDX-License-Identifier: MIT
 * lora_inject - test-only Zephyr LoRa device for native_sim. Stands in for the radio in the packet
 * filter's native checks: received packets come from a host file, transmitted ones go to another.
 * Not firmware; built only through zephcore/filter/tests/device/nativesim.
 * Copy of ../../lora_inject for robust/: adds --lora-inject-poll-ms, nothing else differs.
 *
 *   --lora-inject-rx=<path>  read as it grows; each line "rx <hex> <snr dB> <rssi dBm>"
 *   --lora-inject-tx=<path>  appended: "tx <uptime ms> <hex>" per transmit,
 *                            "rx <uptime ms> <hex> ok|deaf" per injected packet (deaf: receiver not armed)
 *   --lora-inject-poll-ms=<n>  simulated ms between reads of the rx file (default 10; the command-line
 *                              parser presets an option it did not see to UINT32_MAX)
 */

#define DT_DRV_COMPAT zephcore_test_lora_inject

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/drivers/lora.h>
#include <zephyr/kernel.h>

#include <cmdline.h>
#include <nsi_host_trampolines.h>
#include <posix_native_task.h>

/* Linux open(2) flags, passed through nsi_host_open() unchanged. */
#define HOST_O_RDONLY		0
#define HOST_O_WRONLY_APPEND	(01 | 02000)

#define INJECT_POLL_MS	10
#define INJECT_MAX_PKT	255

static char *rx_path;
static char *tx_path;
static uint32_t poll_ms = INJECT_POLL_MS;

struct inject_data {
	const struct device *dev;
	struct lora_modem_config cfg;
	lora_recv_cb cb;
	void *cb_user;
	struct k_poll_signal *tx_sig;
	struct k_work_delayable tx_done;
	int rx_fd;
	int tx_fd;
	char line[2 * INJECT_MAX_PKT + 64];
	size_t line_len;
};

static struct inject_data inject_data0;

static void host_log(struct inject_data *d, const char *what, const uint8_t *buf, size_t len,
		     const char *tail)
{
	char out[2 * INJECT_MAX_PKT + 64];
	int n = snprintf(out, sizeof(out), "%s %lld ", what, (long long)k_uptime_get());

	for (size_t i = 0; i < len && n < (int)sizeof(out) - 16; i++) {
		n += snprintf(out + n, sizeof(out) - n, "%02x", buf[i]);
	}
	n += snprintf(out + n, sizeof(out) - n, "%s%s\n", tail[0] ? " " : "", tail);
	if (d->tx_fd >= 0) {
		(void)nsi_host_write(d->tx_fd, out, n);
	}
}

/* Semtech SX127x/SX126x datasheet time-on-air, explicit header, CRC on. */
static uint32_t inject_airtime(const struct device *dev, uint32_t len)
{
	struct inject_data *d = dev->data;
	const uint32_t sf = d->cfg.datarate ? d->cfg.datarate : 7;
	const uint32_t bw_hz = d->cfg.bandwidth == BW_62_KHZ ? 62500 : (uint32_t)d->cfg.bandwidth * 1000;
	const uint32_t cr = d->cfg.coding_rate ? d->cfg.coding_rate : 1;
	const uint32_t de = (sf >= 11 && bw_hz <= 125000) ? 1 : 0;
	const uint32_t t_sym_us = (uint32_t)(((uint64_t)1 << sf) * 1000000ULL / (bw_hz ? bw_hz : 125000));
	const int32_t num = 8 * (int32_t)len - 4 * (int32_t)sf + 28 + 16;
	const int32_t den = 4 * ((int32_t)sf - 2 * (int32_t)de);
	int32_t payload_sym = 8;

	if (num > 0) {
		payload_sym += ((num + den - 1) / den) * (int32_t)(cr + 4);
	}
	const uint32_t pre = d->cfg.preamble_len ? d->cfg.preamble_len : 8;
	const uint64_t us = (uint64_t)t_sym_us * (4 * pre + 17) / 4 + (uint64_t)t_sym_us * payload_sym;

	return (uint32_t)((us + 999) / 1000);
}

static int inject_config(const struct device *dev, const struct lora_modem_config *cfg)
{
	struct inject_data *d = dev->data;

	d->cfg = *cfg;
	return 0;
}

static void inject_tx_done(struct k_work *work)
{
	struct k_work_delayable *dw = k_work_delayable_from_work(work);
	struct inject_data *d = CONTAINER_OF(dw, struct inject_data, tx_done);
	struct k_poll_signal *sig = d->tx_sig;

	d->tx_sig = NULL;
	if (sig) {
		k_poll_signal_raise(sig, 0);
	}
}

static int inject_send_async(const struct device *dev, uint8_t *data, uint32_t len,
			     struct k_poll_signal *async)
{
	struct inject_data *d = dev->data;
	unsigned int key = irq_lock();

	d->cb = NULL; /* a transmit leaves receive mode, as on the chip */
	irq_unlock(key);
	host_log(d, "tx", data, len, "");
	d->tx_sig = async;
	k_work_reschedule(&d->tx_done, K_MSEC(MAX(1U, inject_airtime(dev, len))));
	return 0;
}

static int inject_send(const struct device *dev, uint8_t *data, uint32_t len)
{
	struct inject_data *d = dev->data;

	host_log(d, "tx", data, len, "");
	k_msleep(inject_airtime(dev, len));
	return 0;
}

static int inject_recv(const struct device *dev, uint8_t *data, uint8_t size, k_timeout_t timeout,
		       int16_t *rssi, int8_t *snr)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(data);
	ARG_UNUSED(size);
	ARG_UNUSED(rssi);
	ARG_UNUSED(snr);
	k_sleep(timeout);
	return -EAGAIN;
}

static int inject_recv_async(const struct device *dev, lora_recv_cb cb, void *user_data)
{
	struct inject_data *d = dev->data;
	unsigned int key = irq_lock();

	d->cb = cb;
	d->cb_user = user_data;
	irq_unlock(key);
	return 0;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* One line "rx <hex> <snr dB> <rssi dBm>"; anything else is ignored. */
static void inject_line(struct inject_data *d, char *line)
{
	static uint8_t pkt[INJECT_MAX_PKT];
	char *hex, *snr_s, *rssi_s, *save;

	if (strncmp(line, "rx ", 3) != 0) return;
	hex = strtok_r(line + 3, " ", &save);
	snr_s = strtok_r(NULL, " ", &save);
	rssi_s = strtok_r(NULL, " ", &save);
	if (!hex || !snr_s || !rssi_s) return;
	size_t n = strlen(hex);
	if (n == 0 || n % 2 || n / 2 > INJECT_MAX_PKT) return;
	for (size_t i = 0; i < n / 2; i++) {
		int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
		if (hi < 0 || lo < 0) return;
		pkt[i] = (uint8_t)(hi << 4 | lo);
	}

	unsigned int key = irq_lock();
	lora_recv_cb cb = d->cb;
	void *user = d->cb_user;
	irq_unlock(key);

	host_log(d, "rx", pkt, n / 2, cb ? "ok" : "deaf");
	if (cb) {
		cb(d->dev, pkt, (uint16_t)(n / 2), (int16_t)atoi(rssi_s), (int8_t)atoi(snr_s), user);
	}
}

static void inject_thread(void *p1, void *p2, void *p3)
{
	struct inject_data *d = p1;
	char buf[256];

	ARG_UNUSED(p2);
	ARG_UNUSED(p3);
	for (;;) {
		k_msleep(poll_ms == UINT32_MAX ? INJECT_POLL_MS : MAX(1U, poll_ms));
		if (d->rx_fd < 0 && rx_path) {
			d->rx_fd = nsi_host_open(rx_path, HOST_O_RDONLY);
		}
		if (d->rx_fd < 0) continue;
		long got;
		while ((got = nsi_host_read(d->rx_fd, buf, sizeof(buf))) > 0) {
			for (long i = 0; i < got; i++) {
				if (buf[i] == '\n') {
					d->line[d->line_len] = 0;
					inject_line(d, d->line);
					d->line_len = 0;
				} else if (d->line_len < sizeof(d->line) - 1) {
					d->line[d->line_len++] = buf[i];
				}
			}
		}
	}
}

K_THREAD_STACK_DEFINE(inject_stack, 4096);
static struct k_thread inject_thread_data;

static int inject_init(const struct device *dev)
{
	struct inject_data *d = dev->data;

	d->dev = dev;
	d->rx_fd = -1;
	d->tx_fd = tx_path ? nsi_host_open(tx_path, HOST_O_WRONLY_APPEND) : -1;
	k_work_init_delayable(&d->tx_done, inject_tx_done);
	k_thread_create(&inject_thread_data, inject_stack, K_THREAD_STACK_SIZEOF(inject_stack),
			inject_thread, d, NULL, NULL, K_PRIO_PREEMPT(2), 0, K_NO_WAIT);
	k_thread_name_set(&inject_thread_data, "lora_inject");
	return 0;
}

static DEVICE_API(lora, inject_api) = {
	.config = inject_config,
	.airtime = inject_airtime,
	.send = inject_send,
	.send_async = inject_send_async,
	.recv = inject_recv,
	.recv_async = inject_recv_async,
};

DEVICE_DT_INST_DEFINE(0, inject_init, NULL, &inject_data0, NULL, POST_KERNEL,
		      CONFIG_LORA_INIT_PRIORITY, &inject_api);

static void inject_add_options(void)
{
	static struct args_struct_t opts[] = {
		{.option = "lora-inject-rx", .name = "path", .type = 's', .dest = (void *)&rx_path,
		 .descript = "File of received packets to inject (lines: rx <hex> <snr> <rssi>)"},
		{.option = "lora-inject-tx", .name = "path", .type = 's', .dest = (void *)&tx_path,
		 .descript = "Existing file to append transmitted and injected packets to"},
		{.option = "lora-inject-poll-ms", .name = "ms", .type = 'u', .dest = (void *)&poll_ms,
		 .descript = "Simulated ms between reads of the rx file (default 10)"},
		ARG_TABLE_ENDMARKER,
	};

	native_add_command_line_opts(opts);
}

NATIVE_TASK(inject_add_options, PRE_BOOT_1, 12);
