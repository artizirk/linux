// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Watchdog driver for the E.E.P.D. PIC24F companion microcontroller.
 *
 * The PIC24F is connected as an I2C slave (normally address 0x60).  It
 * exposes a simple byte interface:
 *   0xa3 <timeout>  set timeout (10..255 seconds), 0 stops the watchdog
 *   0x03            read current timeout
 *   0xb0 0x81       force an immediate board reset
 */

#include <linux/delay.h>
#include <linux/i2c.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/watchdog.h>

#define DRV_NAME		"p24f_wdt"

#define P24F_CMD_WDOG_WRITE	0xa3
#define P24F_CMD_WDOG_READ	0x03
#define P24F_CMD_RESET		0xb0
#define P24F_RESET_MAGIC	0x81

#define P24F_WDOG_MIN_TIMEOUT	10
#define P24F_WDOG_MAX_TIMEOUT	255
#define P24F_WDOG_DEFAULT_TIMEOUT 60

struct p24f_wdt {
	struct i2c_client *client;
	struct watchdog_device wdd;
};

static bool nowayout = WATCHDOG_NOWAYOUT;
module_param(nowayout, bool, 0);
MODULE_PARM_DESC(nowayout, "Watchdog cannot be stopped once started (default="
		 __MODULE_STRING(WATCHDOG_NOWAYOUT) ")");

static int p24f_wdt_write_timeout(struct watchdog_device *wdd,
				  unsigned int timeout)
{
	struct p24f_wdt *priv = watchdog_get_drvdata(wdd);

	return i2c_smbus_write_byte_data(priv->client,
					 P24F_CMD_WDOG_WRITE, timeout);
}

static int p24f_wdt_start(struct watchdog_device *wdd)
{
	return p24f_wdt_write_timeout(wdd, wdd->timeout);
}

static int p24f_wdt_stop(struct watchdog_device *wdd)
{
	return p24f_wdt_write_timeout(wdd, 0);
}

static int p24f_wdt_ping(struct watchdog_device *wdd)
{
	return p24f_wdt_write_timeout(wdd, wdd->timeout);
}

static int p24f_wdt_set_timeout(struct watchdog_device *wdd,
				unsigned int timeout)
{
	int ret;

	ret = p24f_wdt_write_timeout(wdd, timeout);
	if (!ret)
		wdd->timeout = timeout;

	return ret;
}

static unsigned int p24f_wdt_get_timeleft(struct watchdog_device *wdd)
{
	struct p24f_wdt *priv = watchdog_get_drvdata(wdd);
	int ret;

	ret = i2c_smbus_read_byte_data(priv->client, P24F_CMD_WDOG_READ);
	if (ret < 0)
		return 0;

	return ret;
}

static int p24f_wdt_restart(struct watchdog_device *wdd,
			    unsigned long action, void *data)
{
	struct p24f_wdt *priv = watchdog_get_drvdata(wdd);
	union i2c_smbus_data msg = { .byte = P24F_RESET_MAGIC };
	int ret;

	/*
	 * The restart handler runs in atomic context.  Use the unlocked SMBus
	 * transfer instead of i2c_smbus_write_byte_data() so that an interrupted
	 * process cannot leave the I2C bus locked while the system is restarting.
	 */
	ret = __i2c_smbus_xfer(priv->client->adapter, priv->client->addr,
			       priv->client->flags, I2C_SMBUS_WRITE,
			       P24F_CMD_RESET, I2C_SMBUS_BYTE_DATA, &msg);
	if (ret)
		dev_err(&priv->client->dev,
			"failed to trigger PIC24F reset: %d\n", ret);

	/* Give the PIC24F time to assert the reset line. */
	mdelay(500);

	return 0;
}

static const struct watchdog_info p24f_wdt_info = {
	.options = WDIOF_SETTIMEOUT | WDIOF_MAGICCLOSE | WDIOF_KEEPALIVEPING,
	.identity = "E.E.P.D. PIC24F watchdog",
};

static const struct watchdog_ops p24f_wdt_ops = {
	.owner		= THIS_MODULE,
	.start		= p24f_wdt_start,
	.stop		= p24f_wdt_stop,
	.ping		= p24f_wdt_ping,
	.set_timeout	= p24f_wdt_set_timeout,
	.get_timeleft	= p24f_wdt_get_timeleft,
	.restart	= p24f_wdt_restart,
};

static int p24f_wdt_probe(struct i2c_client *client)
{
	struct p24f_wdt *priv;
	int timeout;
	int ret;

	if (!i2c_check_functionality(client->adapter,
				     I2C_FUNC_SMBUS_BYTE_DATA))
		return -EOPNOTSUPP;

	priv = devm_kzalloc(&client->dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->client = client;
	priv->wdd.parent = &client->dev;
	priv->wdd.info = &p24f_wdt_info;
	priv->wdd.ops = &p24f_wdt_ops;
	priv->wdd.min_timeout = P24F_WDOG_MIN_TIMEOUT;
	priv->wdd.max_timeout = P24F_WDOG_MAX_TIMEOUT;
	priv->wdd.timeout = P24F_WDOG_DEFAULT_TIMEOUT;

	watchdog_init_timeout(&priv->wdd, 0, &client->dev);
	watchdog_set_nowayout(&priv->wdd, nowayout);
	watchdog_set_drvdata(&priv->wdd, priv);
	watchdog_set_restart_priority(&priv->wdd, 128);
	i2c_set_clientdata(client, priv);

	/*
	 * Do not arm the watchdog during probe.  If it is already running,
	 * remember its timeout and let the watchdog core keep it alive.
	 */
	timeout = i2c_smbus_read_byte_data(client, P24F_CMD_WDOG_READ);
	if (timeout >= P24F_WDOG_MIN_TIMEOUT &&
	    timeout <= P24F_WDOG_MAX_TIMEOUT) {
		priv->wdd.timeout = timeout;
		set_bit(WDOG_HW_RUNNING, &priv->wdd.status);
	}

	ret = devm_watchdog_register_device(&client->dev, &priv->wdd);
	if (ret)
		return ret;

	dev_info(&client->dev, "registered PIC24F watchdog (timeout %us)\n",
		 priv->wdd.timeout);

	return 0;
}

static const struct of_device_id p24f_wdt_of_match[] = {
	{ .compatible = "eepd,p24f" },
	{ }
};
MODULE_DEVICE_TABLE(of, p24f_wdt_of_match);

static const struct i2c_device_id p24f_wdt_id[] = {
	{ "p24f", 0 },
	{ }
};
MODULE_DEVICE_TABLE(i2c, p24f_wdt_id);

static struct i2c_driver p24f_wdt_driver = {
	.driver = {
		.name = DRV_NAME,
		.of_match_table = p24f_wdt_of_match,
	},
	.probe = p24f_wdt_probe,
	.id_table = p24f_wdt_id,
};
module_i2c_driver(p24f_wdt_driver);

MODULE_AUTHOR("E.E.P.D. GmbH <sales@eepd.de>");
MODULE_DESCRIPTION("E.E.P.D. PIC24F companion microcontroller watchdog");
MODULE_LICENSE("GPL");
