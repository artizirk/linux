// SPDX-License-Identifier: GPL-2.0+
/*
 * Rockchip RK30/RK312x ADC battery gauge.
 *
 * The G90 board measures the battery through SARADC channel 0 with a
 * resistor divider and reports charging from the DC-detect GPIO.  The
 * vendor DTB carries the divider and the discharge/charge voltage curves
 * in "bat_table":
 *
 *   [0..3]  unused
 *   [4]     pull-up divider resistance (kohm)
 *   [5]     pull-down divider resistance (kohm)
 *   [6..16] discharge voltage curve (mV, 0% .. 100% in 10% steps)
 *   [17..27] charge voltage curve (mV, 0% .. 100% in 10% steps)
 */

#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/iio/consumer.h>
#include <linux/math64.h>
#include <linux/minmax.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/power_supply.h>
#include <linux/workqueue.h>

#define RK30_ADC_MAX		1024
#define RK30_TABLE_SIZE		28
#define RK30_CURVE_POINTS	11
#define RK30_POLL_INTERVAL	msecs_to_jiffies(5000)
#define RK30_LOW_BATTERY_PCT	15

struct rk30_adc_battery {
	struct device *dev;
	struct iio_channel *channel;
	struct power_supply *psy;
	struct power_supply_desc psy_desc;
	struct delayed_work work;
	struct mutex lock;

	struct gpio_desc *dc_det;
	struct gpio_desc *led_red;
	struct gpio_desc *led_blue;

	bool is_dc_charge;

	u32 ref_mv;
	u32 r_up;
	u32 r_down;
	u32 dis_voltage[RK30_CURVE_POINTS];
	u32 chg_voltage[RK30_CURVE_POINTS];

	int voltage_mv;
	int capacity;
	int status;
	bool charging;
};

static int rk30_battery_read_mv(struct rk30_adc_battery *bat)
{
	int raw, ret;
	u64 num;

	ret = iio_read_channel_raw(bat->channel, &raw);
	if (ret < 0)
		return ret;
	if (raw < 0)
		return -EINVAL;

	num = (u64)raw * bat->ref_mv * ((u64)bat->r_up + bat->r_down);
	num = div64_u64(num, (u64)RK30_ADC_MAX * bat->r_down);

	return (int)num;
}

static int rk30_battery_curve_to_capacity(const u32 *curve, int mv)
{
	int i;

	if (mv <= curve[0])
		return 0;
	if (mv >= curve[RK30_CURVE_POINTS - 1])
		return 100;

	for (i = 0; i < RK30_CURVE_POINTS - 1; i++) {
		u32 lo = curve[i];
		u32 hi = curve[i + 1];
		int span = (int)hi - (int)lo;

		if (mv <= (int)hi) {
			if (span <= 0)
				return i * 10;
			return i * 10 + DIV_ROUND_CLOSEST((mv - (int)lo) * 10,
							   span);
		}
	}

	return 100;
}

static void rk30_battery_update(struct rk30_adc_battery *bat)
{
	const u32 *curve;
	int mv, capacity, status;
	bool charging, changed;

	mv = rk30_battery_read_mv(bat);
	if (mv < 0) {
		dev_err_ratelimited(bat->dev, "failed to read battery ADC: %d\n", mv);
		return;
	}

	charging = false;
	if (bat->is_dc_charge && bat->dc_det) {
		int det = gpiod_get_value_cansleep(bat->dc_det);

		if (det < 0)
			dev_err_ratelimited(bat->dev,
					    "failed to read DC detect GPIO: %d\n",
					    det);
		else
			charging = det > 0;
	}

	if (charging)
		curve = bat->chg_voltage;
	else
		curve = bat->dis_voltage;

	capacity = rk30_battery_curve_to_capacity(curve, mv);

	if (charging)
		status = capacity >= 100 ? POWER_SUPPLY_STATUS_FULL :
					   POWER_SUPPLY_STATUS_CHARGING;
	else
		status = POWER_SUPPLY_STATUS_DISCHARGING;

	mutex_lock(&bat->lock);
	changed = bat->charging != charging || bat->capacity != capacity ||
		  bat->status != status;
	if (changed) {
		bat->charging = charging;
		bat->voltage_mv = mv;
		bat->capacity = capacity;
		bat->status = status;
	} else {
		bat->voltage_mv = mv;
	}
	mutex_unlock(&bat->lock);

	/*
	 * On the G90 PCB the primary red charge indicator is hardware-wired to
	 * the charger IC.  The two GPIO-controlled LEDs are active-high status
	 * indicators: blue (GPIO2_D3) stays on during normal operation and the
	 * secondary red LED (GPIO2_D2) warns when battery capacity is low.
	 */
	if (bat->led_red)
		gpiod_set_value_cansleep(bat->led_red,
					 capacity < RK30_LOW_BATTERY_PCT);
	if (bat->led_blue)
		gpiod_set_value_cansleep(bat->led_blue,
					 capacity >= RK30_LOW_BATTERY_PCT);

	if (changed && bat->psy)
		power_supply_changed(bat->psy);
}

static void rk30_battery_work(struct work_struct *work)
{
	struct rk30_adc_battery *bat =
		container_of(to_delayed_work(work), struct rk30_adc_battery, work);

	rk30_battery_update(bat);
	schedule_delayed_work(&bat->work, RK30_POLL_INTERVAL);
}

static int rk30_battery_get_property(struct power_supply *psy,
				     enum power_supply_property psp,
				     union power_supply_propval *val)
{
	struct rk30_adc_battery *bat = power_supply_get_drvdata(psy);
	int ret = 0;

	mutex_lock(&bat->lock);
	switch (psp) {
	case POWER_SUPPLY_PROP_STATUS:
		val->intval = bat->status;
		break;
	case POWER_SUPPLY_PROP_PRESENT:
		val->intval = 1;
		break;
	case POWER_SUPPLY_PROP_CAPACITY:
		val->intval = bat->capacity;
		break;
	case POWER_SUPPLY_PROP_VOLTAGE_NOW:
		val->intval = bat->voltage_mv * 1000;
		break;
	case POWER_SUPPLY_PROP_TECHNOLOGY:
		val->intval = POWER_SUPPLY_TECHNOLOGY_LION;
		break;
	case POWER_SUPPLY_PROP_HEALTH:
		val->intval = POWER_SUPPLY_HEALTH_GOOD;
		break;
	default:
		ret = -EINVAL;
		break;
	}
	mutex_unlock(&bat->lock);

	return ret;
}

static const enum power_supply_property rk30_battery_props[] = {
	POWER_SUPPLY_PROP_STATUS,
	POWER_SUPPLY_PROP_PRESENT,
	POWER_SUPPLY_PROP_CAPACITY,
	POWER_SUPPLY_PROP_VOLTAGE_NOW,
	POWER_SUPPLY_PROP_TECHNOLOGY,
	POWER_SUPPLY_PROP_HEALTH,
};

static void rk30_battery_cancel_work(void *data)
{
	struct rk30_adc_battery *bat = data;

	cancel_delayed_work_sync(&bat->work);
}

static int rk30_battery_suspend(struct device *dev)
{
	struct rk30_adc_battery *bat = dev_get_drvdata(dev);

	cancel_delayed_work_sync(&bat->work);
	return 0;
}

static int rk30_battery_resume(struct device *dev)
{
	struct rk30_adc_battery *bat = dev_get_drvdata(dev);

	rk30_battery_update(bat);
	schedule_delayed_work(&bat->work, RK30_POLL_INTERVAL);
	return 0;
}

static DEFINE_SIMPLE_DEV_PM_OPS(rk30_battery_pm_ops, rk30_battery_suspend,
				rk30_battery_resume);

static int rk30_adc_battery_parse_dt(struct rk30_adc_battery *bat,
				     struct device_node *np)
{
	u32 table[RK30_TABLE_SIZE];
	u32 val;
	int ret, i;

	ret = of_property_read_u32(np, "ref_voltage", &bat->ref_mv);
	if (ret)
		return dev_err_probe(bat->dev, ret,
				     "missing ref_voltage property\n");

	ret = of_property_read_u32_array(np, "bat_table", table,
					 ARRAY_SIZE(table));
	if (ret)
		return dev_err_probe(bat->dev, ret,
				     "missing or short bat_table property\n");

	bat->r_up = table[4];
	bat->r_down = table[5];
	if (!bat->r_up || !bat->r_down)
		return dev_err_probe(bat->dev, -EINVAL,
				     "invalid divider in bat_table\n");

	for (i = 0; i < RK30_CURVE_POINTS; i++) {
		bat->dis_voltage[i] = table[6 + i];
		bat->chg_voltage[i] = table[17 + i];
	}

	ret = of_property_read_u32(np, "is_dc_charge", &val);
	if (ret)
		bat->is_dc_charge = of_property_read_bool(np, "is_dc_charge");
	else
		bat->is_dc_charge = val != 0;

	return 0;
}

static int rk30_adc_battery_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct power_supply_config psy_cfg = {};
	struct rk30_adc_battery *bat;
	int ret;

	bat = devm_kzalloc(dev, sizeof(*bat), GFP_KERNEL);
	if (!bat)
		return -ENOMEM;

	bat->dev = dev;
	mutex_init(&bat->lock);
	bat->status = POWER_SUPPLY_STATUS_DISCHARGING;

	ret = rk30_adc_battery_parse_dt(bat, dev->of_node);
	if (ret)
		return ret;

	bat->channel = devm_iio_channel_get(dev, "battery");
	if (IS_ERR(bat->channel))
		return dev_err_probe(dev, PTR_ERR(bat->channel),
				     "failed to get battery ADC channel\n");

	bat->dc_det = devm_gpiod_get_optional(dev, "dc-det", GPIOD_IN);
	if (IS_ERR(bat->dc_det))
		return dev_err_probe(dev, PTR_ERR(bat->dc_det),
				     "failed to get DC detect GPIO\n");

	bat->led_red = devm_gpiod_get_optional(dev, "charger-red", GPIOD_OUT_LOW);
	if (IS_ERR(bat->led_red))
		return dev_err_probe(dev, PTR_ERR(bat->led_red),
				     "failed to get charger red LED GPIO\n");

	bat->led_blue = devm_gpiod_get_optional(dev, "charger-blue", GPIOD_OUT_HIGH);
	if (IS_ERR(bat->led_blue))
		return dev_err_probe(dev, PTR_ERR(bat->led_blue),
				     "failed to get charger blue LED GPIO\n");

	psy_cfg.drv_data = bat;
	psy_cfg.fwnode = dev_fwnode(dev);
	bat->psy_desc.name = "battery";
	bat->psy_desc.type = POWER_SUPPLY_TYPE_BATTERY;
	bat->psy_desc.properties = rk30_battery_props;
	bat->psy_desc.num_properties = ARRAY_SIZE(rk30_battery_props);
	bat->psy_desc.get_property = rk30_battery_get_property;

	INIT_DELAYED_WORK(&bat->work, rk30_battery_work);

	/* Take the first sample before exposing a zeroed power supply. */
	rk30_battery_update(bat);

	bat->psy = devm_power_supply_register(dev, &bat->psy_desc, &psy_cfg);
	if (IS_ERR(bat->psy))
		return dev_err_probe(dev, PTR_ERR(bat->psy),
				     "failed to register battery power supply\n");

	ret = devm_add_action_or_reset(dev, rk30_battery_cancel_work, bat);
	if (ret)
		return ret;

	schedule_delayed_work(&bat->work, RK30_POLL_INTERVAL);

	return 0;
}

static const struct of_device_id rk30_adc_battery_of_match[] = {
	{ .compatible = "rk30-adc-battery" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, rk30_adc_battery_of_match);

static struct platform_driver rk30_adc_battery_driver = {
	.driver = {
		.name = "rk30-adc-battery",
		.of_match_table = rk30_adc_battery_of_match,
		.pm = pm_sleep_ptr(&rk30_battery_pm_ops),
	},
	.probe = rk30_adc_battery_probe,
};
module_platform_driver(rk30_adc_battery_driver);

MODULE_AUTHOR("G90 mainline port");
MODULE_DESCRIPTION("Rockchip RK30 ADC battery gauge");
MODULE_LICENSE("GPL");
