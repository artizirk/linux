// SPDX-License-Identifier: GPL-2.0
/*
 * Seekwave SV6160 / Rockchip RK915 WiFi Driver — SDIO Interface
 * Copyright (c) 2025 Joel Wirāmu Pauling <aenertia@aenertia.net>
 */
#include <linux/module.h>
#include <linux/mmc/sdio_func.h>
#include <linux/mmc/sdio_ids.h>
#include <linux/mmc/sdio.h>
#include <linux/mmc/host.h>
#include <linux/mmc/core.h>
#include <linux/pm_runtime.h>
#include <linux/delay.h>
#include <linux/of_address.h>
#include <linux/of_irq.h>
#include <linux/gpio/consumer.h>
#include <linux/platform_device.h>
#include <linux/interrupt.h>
#include "sv6160.h"

static const struct sdio_device_id sv6160_id_table[] = {
	{ SDIO_DEVICE(SDIO_VENDOR_ID_SSV, SDIO_DEVICE_ID_SV6160) },
	{ SDIO_DEVICE(SDIO_VENDOR_ID_SSV_ALT, SDIO_DEVICE_ID_SV6160_ALT) },
	{ }
};
MODULE_DEVICE_TABLE(sdio, sv6160_id_table);

/* Threaded OOB host-wake IRQ (vendor rk915 model).
 * Registered with a NULL primary handler + IRQF_ONESHOT, so the kernel masks
 * the level line when it asserts, runs THIS in thread context, and unmasks it
 * only when we return — after we have drained the aggregate and clear+notify'd
 * the firmware (which de-asserts the line).  This is the vendor's low-latency,
 * kernel-managed masking model, replacing the old hardirq + workqueue + manual
 * disable_irq/enable_irq scheme. */
static irqreturn_t sv6160_gpio_irq_thread(int irq, void *dev_id)
{
	struct sv6160_softc *sc = dev_id;

	/* Nothing to drain into yet (firmware being uploaded, core_init not done)
	 * or the host is on its way into suspend: leave the wake where it is.
	 * The line is level-high and ONESHOT, so returning re-fires this thread
	 * as soon as it is unmasked; the sleep turns that spin into a 1 ms poll
	 * for the few ms either window lasts.  Draining while suspended did
	 * CMD53s against a host being clock-gated and set sdio_wedged. */
	if (!sc || !READ_ONCE(sc->is_firmware_loaded) ||
	    READ_ONCE(sc->is_suspended) || READ_ONCE(sc->shutting_down)) {
		usleep_range(1000, 2000);
		return IRQ_HANDLED;
	}
	sc->gpio_irq_count++;
	dev_dbg(&sc->func->dev, "GPIOIRQ #%u\n", sc->gpio_irq_count);
	atomic_set(&sc->gpio_irq_pending, 1);
	sv6160_rx_drain(sc);

	return IRQ_HANDLED;
}

/* SDIO in-band interrupt handler — called when the SV6160 asserts the
 * SDIO DATA1 interrupt line. This is the standard SDIO interrupt
 * mechanism and may be used instead of (or alongside) GPIO. */
static void sv6160_sdio_irq_handler(struct sdio_func *func)
{
	struct sv6160_softc *sc = sdio_get_drvdata(func);

	if (sc && READ_ONCE(sc->is_firmware_loaded)) {
		sc->gpio_irq_count++;  /* reuse counter for diagnostics */
		atomic_set(&sc->gpio_irq_pending, 1);
		/* Do NOT reset last_recv_len — same reasoning as GPIO
		 * handler.  Only rpu_send_cmd resets the stale guard
		 * (after sending a command that expects a response). */
		if (!READ_ONCE(sc->is_suspended) &&
		    !READ_ONCE(sc->shutting_down))
			schedule_work(&sc->rx_work);
	}
}

/*
 * SDIO device initialization — matches vendor rk915 BSP sdio_device_init():
 * - CCCR 0x04 = 0x07 (interrupt enable, all functions + master)
 * - CCCR 0x16 = 0x80 (route IRQ to the host-wake GPIO, not in-band DAT1)
 * - Block size 512 in the core-negotiated 4-bit mode (bus width untouched)
 * - reg34/reg33 = 0x02 (enable host interrupt generation), clear reg32
 */
static int sv6160_sdio_device_init(struct sdio_func *func)
{
	int ret, error;
	u8 val;

	sdio_claim_host(func);

	/* Enable interrupts in CCCR (function 0, register 0x04) */
	sdio_f0_writeb(func, 0x07, 0x04, &error);
	if (error)
		dev_warn(&func->dev, "CCCR IEN write failed: %d\n", error);

	/* Switch chip to GPIO interrupt mode (gamely BSP requirement).
	 * MUST be set BEFORE firmware boot — the firmware reads this
	 * during init to decide whether to signal via GPIO or SDIO DATA1.
	 * Without this, WiFi RX frame events may never reach the host
	 * even though command responses work via SDIO in-band. */
	sdio_f0_writeb(func, 0x80, 0x16, &error);
	if (error)
		dev_warn(&func->dev, "CCCR 0x16 GPIO mode write failed: %d\n",
			 error);
	else
		dev_info(&func->dev, "CCCR 0x16=0x80: GPIO interrupt mode enabled\n");

	/* Keep the core-negotiated 4-BIT bus width for the data path — this is
	 * what the vendor rk915 sdio_device_init() does (it never touches bus
	 * width).  The vendor's 1-bit switch lives in sdio_disable_wide(), a
	 * SUSPEND-only path (io_ejtag) — "devices that remain active during a
	 * system suspend are put back into 1-bit mode".  An earlier revision
	 * here force-switched to 1-bit at init after misreading that suspend
	 * path as the init path; 1-bit made the SDIO data path fragile
	 * (intermittent -110 CMD53 read timeouts that permanently wedge the DW
	 * MMC controller into -16/-EBUSY).  The OOB host-wake GPIO IRQ we rely
	 * on is a separate physical line, independent of SDIO data bus width,
	 * so 4-bit does not affect async host-wake delivery. */

	/* Set block size (configurable via sdio_blksize param, default 512) */
	{
		int blksize = sv6160_get_sdio_blksize();

		ret = sdio_set_block_size(func, blksize);
		if (ret) {
			dev_err(&func->dev, "Block size %d failed: %d\n",
				blksize, ret);
			sdio_release_host(func);
			return ret;
		}
	}

	/* Enable host interrupt generation */
	sdio_writeb(func, 0x02, 34, &error);
	sdio_writeb(func, 0x02, 33, &error);

	/* Clear any pending interrupt */
	val = sdio_readb(func, 32, &error);
	sdio_writeb(func, val, 32, &error);

	sdio_release_host(func);

	dev_info(&func->dev, "SDIO device init complete (blksize=%d)\n",
		 sv6160_get_sdio_blksize());
	return 0;
}

/*
 * Re-boot the firmware from cold — mirrors the vendor's down_fw_in_probe=0
 * model.  The vendor downloads+starts the firmware at .start (interface up),
 * immediately before RPU_CMD_RESET, so RESET always runs on a freshly-booted
 * MCU.  Our probe boots at insmod; by the time mac_start runs RESET the MCU
 * has been running a while and (measured) the firmware's async host-wake gate
 * (tx_enabled) is shut after our RESET while the vendor's is open.  Resetting
 * the MCU to WAIT_FW and re-uploading right before RESET replicates the vendor.
 *
 * The OOB host-wake GPIO IRQ is a separate GPIO line and survives the card
 * reset; only the in-band SDIO IRQ is card-bound, and we do not depend on it.
 */
int sv6160_sdio_fw_reboot(struct sv6160_softc *sc)
{
	struct sdio_func *func = sc->func;
	int ret;

	WRITE_ONCE(sc->is_firmware_loaded, false);

	sdio_claim_host(func);
	ret = mmc_hw_reset(func->card);
	if (ret)
		dev_warn(&func->dev, "fw_reboot: mmc_hw_reset failed: %d\n", ret);
	func->enable_timeout = jiffies_to_msecs(HZ);
	ret = sdio_enable_func(func);
	sdio_release_host(func);
	if (ret) {
		dev_err(&func->dev, "fw_reboot: sdio_enable_func failed: %d\n", ret);
		return ret;
	}

	ret = sv6160_sdio_device_init(func);
	if (ret) {
		dev_err(&func->dev, "fw_reboot: device_init failed: %d\n", ret);
		return ret;
	}

	ret = sv6160_boot_firmware(sc);
	dev_info(&func->dev, "fw_reboot: fresh firmware boot ret=%d\n", ret);
	if (!ret)
		WRITE_ONCE(sc->is_firmware_loaded, true); /* IRQ paths may drain */
	return ret;
}

/* PM Suspend/Resume
 *
 * These had never executed once before 2026-09-12: ROCKNIX's idle "suspend" is
 * /usr/bin/rocknix-fake-suspend, which only freezes and thaws processes and
 * never writes /sys/power/state, so the kernel PM path -- and therefore these
 * callbacks -- was never entered on this platform.  They are logged because
 * there is otherwise no way to tell whether they ran at all.
 */

static int __maybe_unused sv6160_pm_suspend(struct device *dev)
{
	struct sdio_func    *func = dev_to_sdio_func(dev);
	struct sv6160_softc *sc   = sdio_get_drvdata(func);
	mmc_pm_flag_t        flags = MMC_PM_KEEP_POWER;
	int                  ret;

	if (!sc || !READ_ONCE(sc->is_firmware_loaded))
		return 0;

	dev_info(sc->dev, "PM suspend: started=%d assoc=%d\n",
		 sc->is_started, sc->assoc);
	WRITE_ONCE(sc->is_suspended, true);

	/* Stop queue submission and periodic beacon first, then quiesce all
	 * IRQ/work paths that can issue SDIO I/O before the host suspends. */
	sv6160_stop_queues(sc);
	if (sc->beacon_enabled) {
		sc->beacon_suspended = true;
		sc->beacon_enabled = false;
	}
	timer_delete_sync(&sc->bcn_timer);
	if (sc->host_wake_irq > 0)
		synchronize_irq(sc->host_wake_irq);
	sv6160_cancel_works(sc);

	sv6160_notify_pm(sc, 0);  /* sleep */

	if (device_may_wakeup(dev))
		flags |= MMC_PM_WAKE_SDIO_IRQ;

	ret = sdio_set_host_pm_flags(func, flags);
	dev_info(sc->dev, "PM suspend: keep_power%s -> %d\n",
		 (flags & MMC_PM_WAKE_SDIO_IRQ) ? "+wake_sdio_irq" : "", ret);
	if (ret) {
		/* PM core will not call .resume after a failed .suspend. */
		WRITE_ONCE(sc->is_suspended, false);
		sv6160_notify_pm(sc, 1);
		if (sc->beacon_suspended) {
			sc->beacon_suspended = false;
			if (sc->is_started) {
				sc->beacon_enabled = true;
				mod_timer(&sc->bcn_timer,
					  jiffies + msecs_to_jiffies(
					  sc->beacon_int ? sc->beacon_int - 10 : 90));
			}
		}
		sv6160_start_queues(sc);
		if (sc->is_started) {
			schedule_work(&sc->rx_work);
			schedule_delayed_work(&sc->rx_poll,
					      msecs_to_jiffies(10));
		}
	}
	return ret;
}

static int __maybe_unused sv6160_pm_resume(struct device *dev)
{
	struct sdio_func    *func = dev_to_sdio_func(dev);
	struct sv6160_softc *sc   = sdio_get_drvdata(func);

	if (!sc || !READ_ONCE(sc->is_firmware_loaded))
		return 0;

	dev_info(sc->dev, "PM resume: started=%d assoc=%d\n",
		 sc->is_started, sc->assoc);
	WRITE_ONCE(sc->is_suspended, false);
	sv6160_notify_pm(sc, 1);  /* wakeup */
	sv6160_start_queues(sc);
	if (sc->beacon_suspended) {
		sc->beacon_suspended = false;
		if (sc->is_started) {
			sc->beacon_enabled = true;
			mod_timer(&sc->bcn_timer,
				  jiffies + msecs_to_jiffies(
				  sc->beacon_int ? sc->beacon_int - 10 : 90));
		}
	}

	sc->last_activity = jiffies;
	if (sc->is_started) {
		schedule_work(&sc->rx_work);
		schedule_delayed_work(&sc->rx_poll, msecs_to_jiffies(10));
	}

	return 0;
}

static DEFINE_SIMPLE_DEV_PM_OPS(sv6160_pm_ops, sv6160_pm_suspend, sv6160_pm_resume);

/* Register the level-triggered OOB host-wake IRQ only after boot_firmware()
 * has cleared the power-on GPIO state and core_init() has allocated rx_buf
 * and initialized all work items.  core_init calls this before exposing the
 * wiphy so userspace cannot bring the interface up before the IRQ exists. */
void sv6160_register_gpio_irq(struct sv6160_softc *sc)
{
	struct device_node *np = sc->func->dev.of_node;
	struct gpio_desc *wake_gpio;
	unsigned long irq_flags = IRQF_ONESHOT;
	int ret;

	/* Ensure the host-wake pin is explicitly configured as an input before
	 * requesting the IRQ: early boot firmware can leave the pin (e.g.
	 * RK3128 GPIO3_C1 / pmic-sleep) set as an output, which causes
	 * gpiochip_lock_as_irq() to fail with -EIO. */
	wake_gpio = devm_gpiod_get_optional(&sc->func->dev, "host-wake",
					    GPIOD_IN);
	if (IS_ERR(wake_gpio)) {
		dev_warn(&sc->func->dev, "host-wake GPIO request failed: %ld\n",
			 PTR_ERR(wake_gpio));
		wake_gpio = NULL;
	}

	if (np) {
		sc->host_wake_irq = of_irq_get_byname(np, "host-wake");
		if (sc->host_wake_irq <= 0)
			sc->host_wake_irq = of_irq_get(np, 0);
	}
	if (sc->host_wake_irq <= 0 && wake_gpio) {
		sc->host_wake_irq = gpiod_to_irq(wake_gpio);
		irq_flags |= IRQF_TRIGGER_HIGH;
	}
	if (sc->host_wake_irq <= 0)
		return;

	/* Vendor model: THREADED IRQ, NULL primary + IRQF_ONESHOT.
	 * The DTS trigger (LEVEL_HIGH) is kept; the kernel masks the level line
	 * on assert and unmasks after the thread drains and ACKs the firmware.
	 * No IRQF_NO_SUSPEND: it is documented as incompatible with the
	 * enable_irq_wake() below and kept the thread draining a suspended host. */
	ret = devm_request_threaded_irq(&sc->func->dev, sc->host_wake_irq,
					NULL, sv6160_gpio_irq_thread,
					irq_flags, "sv6160", sc);
	if (ret) {
		dev_warn(&sc->func->dev, "GPIO IRQ %d failed: %d\n",
			 sc->host_wake_irq, ret);
		sc->host_wake_irq = 0;
	} else {
		enable_irq_wake(sc->host_wake_irq);
		dev_info(&sc->func->dev,
			 "GPIO IRQ %d registered (threaded, ONESHOT)\n",
			 sc->host_wake_irq);
	}
}

/*
 * Probe — only bind to SDIO function 1 (function 2 is unused/BT).
 * The vendor rk915 driver only uses function 1 for all WiFi I/O.
 */
static int sv6160_probe(struct sdio_func *func,
			const struct sdio_device_id *id)
{
	struct sv6160_softc *sc;
	struct ieee80211_hw *hw;
	bool pm_runtime_on = false;
	int ret;

	dev_info(&func->dev, "SV6160 (RK915) probe: func=%d vendor=0x%04x device=0x%04x\n",
		 func->num, id->vendor, id->device);

	/* Only use SDIO function 1 — skip function 2 */
	if (func->num != 1) {
		dev_info(&func->dev, "Skipping SDIO function %d (only func 1 used)\n",
			 func->num);
		return -ENODEV;
	}

	sdio_claim_host(func);

	/*
	 * Reset the MCU to the WAIT_FW state before uploading firmware.
	 * On a warm start — a driver reload, or a prior driver (e.g. the
	 * rk915 BSP port) that left the MCU running its firmware — the chip
	 * is well past WAIT_FW, and the very first firmware-upload CMD53 write
	 * to SDIO addr 0 times out (-110) because the running firmware is not
	 * listening for an upload.  mmc_hw_reset() re-runs the SDIO pwrseq
	 * (toggles the chip reset GPIO) so the MCU comes up cold.  The vendor
	 * rk915 driver does the same in its probe/power-cycle path.  Must be
	 * called with the host claimed (it does not self-claim).
	 */
	ret = mmc_hw_reset(func->card);
	if (ret)
		dev_warn(&func->dev, "mmc_hw_reset failed: %d (continuing)\n", ret);
	/* the CIS re-parse after reset can leave a bogus 0 ms enable timeout */
	func->enable_timeout = jiffies_to_msecs(HZ);

	ret = sdio_enable_func(func);
	if (ret) {
		dev_err(&func->dev, "sdio_enable_func failed: %d\n", ret);
		sdio_release_host(func);
		return ret;
	}

	/* Set LENIENT_FN0 quirk for f0 register access */
	func->card->quirks |= MMC_QUIRK_LENIENT_FN0;

	/* RK912 quirk: CIS may have broken enable_timeout and max_blksize
	 * due to short/malformed CIS tuple. Override with sane defaults. */
	func->enable_timeout = jiffies_to_msecs(HZ);
	if (func->max_blksize == 0)
		func->max_blksize = 512;

	sdio_release_host(func);

	/* Full SDIO device initialization (block size, interrupts, etc) */
	ret = sv6160_sdio_device_init(func);
	if (ret) {
		/* A bare -110 here is almost always one specific thing, and it
		 * cost an afternoon to pin down: the system went through a real
		 * (deep) suspend while NO driver was bound to this function.
		 * Nothing then requested MMC_PM_KEEP_POWER, and on resume the
		 * mmc2 host is never re-initialised at all -- the resume log
		 * shows bus-speed/tuning lines for the storage host and none
		 * for this one -- so the card is unreachable.  The
		 * mmc_hw_reset() above returns success and does not help,
		 * because the problem is the host, not the card.  Reloading the
		 * module does not clear it either.
		 *
		 * Recovery is to power-cycle the controller:
		 *   echo ff380000.mmc > /sys/bus/platform/drivers/dwmmc_rockchip/unbind
		 *   echo ff380000.mmc > /sys/bus/platform/drivers/dwmmc_rockchip/bind
		 * Keeping the driver loaded across suspend avoids it entirely;
		 * that path is tested and works (link and IP survive).
		 */
		if (ret == -ETIMEDOUT)
			dev_err(&func->dev,
				"SDIO init timed out (-110). If the system suspended with this driver unloaded, the mmc host was not resumed; power-cycle it with unbind/bind on dwmmc_rockchip, or keep the driver loaded across suspend.\n");
		/* Do NOT try to escalate to sv6160_rebind_sdio_host() here.  It
		 * looks like the right place and it cannot work: once the bus is
		 * hard-wedged this probe is never entered at all.  sdio_bus_probe()
		 * calls sdio_set_block_size() before drv->probe, that CMD52 fails
		 * -EBUSY, and the core logs "probe with driver sv6160 failed with
		 * error -16" without ever calling us -- verified on hardware, the
		 * failing reloads have no probe entry line in dmesg.
		 *
		 * The driver can only rescue the host while it still HOLDS the
		 * device, so the escalation lives in the bring-up retry path
		 * instead.  A driver that has been rmmod'ed on a wedged bus is
		 * already past helping itself; that state needs the unbind/bind
		 * below, by hand.  (It is also not something production does --
		 * only a test harness reloads a wedged driver.) */
		goto err_disable;
	}

	/* Allocate mac80211 hardware struct */
	hw = ieee80211_alloc_hw(sizeof(struct sv6160_softc), &sv6160_ops);
	if (!hw) {
		ret = -ENOMEM;
		goto err_disable;
	}

	sc = hw->priv;
	sc->func = func;
	sc->hw   = hw;
	sc->dev  = &func->dev;
	sc->host_wake_irq = 0;
	mutex_init(&sc->lock);

	/* sdio_memcpy_toio() builds a scatterlist with virt_to_page(), which
	 * is invalid for vmalloc addresses (e.g. VMAP_STACK command structs or
	 * firmware buffers). Always bounce writes through kmalloc'd lowmem. */
	sc->sdio_bounce = devm_kmalloc(&func->dev, SV6160_SDIO_BOUNCE_SIZE,
				       GFP_KERNEL);
	if (!sc->sdio_bounce) {
		ret = -ENOMEM;
		goto err_free_hw;
	}

	sdio_set_drvdata(func, sc);

	pm_runtime_set_active(&func->dev);
	pm_runtime_enable(&func->dev);
	pm_runtime_on = true;

	/* Register the SDIO in-band IRQ before firmware boot.  Its handler
	 * gates on is_firmware_loaded, which core_init raises only once the
	 * drain has its buffer, works and completion to land in.  The GPIO
	 * host-wake IRQ is registered after firmware boot + core_init below so
	 * it cannot spin on the power-on GPIO level before that state exists. */
	sdio_claim_host(func);
	ret = sdio_claim_irq(func, sv6160_sdio_irq_handler);
	sdio_release_host(func);
	if (ret)
		dev_warn(&func->dev, "sdio_claim_irq failed: %d\n", ret);
	else
		dev_info(&func->dev, "SDIO in-band IRQ registered\n");

	/* Boot firmware, allocate/init core state and register GPIO IRQ
	 * before core_init exposes the mac80211 device. */
	ret = sv6160_boot_firmware(sc);
	if (ret == 0)
		ret = sv6160_core_init(sc);

	if (ret)
		goto err_free;

	return 0;

err_free:
	/* Tear everything down BEFORE ieee80211_free_hw(), which frees sc --
	 * both handlers take sc as their data. */
	if (sc->host_wake_irq > 0) {
		disable_irq_wake(sc->host_wake_irq);
		devm_free_irq(&func->dev, sc->host_wake_irq, sc);
	}
	sdio_claim_host(func);
	sdio_release_irq(func);
	sdio_release_host(func);
	/* Freeing the IRQs synchronises their handlers but does not flush a
	 * work item one of them already queued (the in-band handler and the
	 * drain's OOM re-arm both schedule rx_work).  core_init has run far
	 * enough to have INIT_WORK'd it whenever the failure came from
	 * register_hw. */
	WRITE_ONCE(sc->is_firmware_loaded, false);
	if (sc->rx_work.func) {
		sv6160_cancel_works(sc);
		skb_queue_purge(&sc->tx_queue);
		skb_queue_purge(&sc->cmd_pending);
	}
	if (pm_runtime_on)
		pm_runtime_disable(&func->dev);
	ieee80211_free_hw(hw);
	goto err_disable;
err_free_hw:
	ieee80211_free_hw(hw);
err_disable:
	sdio_claim_host(func);
	sdio_disable_func(func);
	sdio_release_host(func);
	return ret;
}

static void sv6160_remove(struct sdio_func *func)
{
	struct sv6160_softc *sc = sdio_get_drvdata(func);

	if (!sc)
		return;

	/* Stop both handlers and flush their threads BEFORE core_exit(), whose
	 * last statement is ieee80211_unregister_hw(): an event drained in that
	 * window reaches handlers that call into a wiphy being torn down
	 * (SCAN_COMPLETE -> ieee80211_scan_completed() after wiphy_unregister()'s
	 * final cancel).  free_irq() also waits for a threaded handler that is
	 * already mid-drain on this level line. */
	WRITE_ONCE(sc->is_firmware_loaded, false);
	if (sc->host_wake_irq > 0) {
		disable_irq_wake(sc->host_wake_irq);
		devm_free_irq(&func->dev, sc->host_wake_irq, sc);
	}
	sdio_claim_host(func);
	sdio_release_irq(func);
	sdio_release_host(func);

	/* Cancels every work/timer that can touch sc or the bus, then
	 * unregisters mac80211. */
	sv6160_core_exit(sc);
	pm_runtime_disable(&func->dev);

	ieee80211_free_hw(sc->hw);

	sdio_claim_host(func);
	sdio_disable_func(func);
	sdio_release_host(func);
}

static struct sdio_driver sv6160_driver = {
	.name     = "sv6160",
	.id_table = sv6160_id_table,
	.probe    = sv6160_probe,
	.remove   = sv6160_remove,
	.drv = {
		.pm = pm_ptr(&sv6160_pm_ops),
	},
};

module_sdio_driver(sv6160_driver);

MODULE_LICENSE("GPL");
MODULE_FIRMWARE(SV6160_FW_NAME);
MODULE_FIRMWARE(SV6160_PATCH_NAME);
