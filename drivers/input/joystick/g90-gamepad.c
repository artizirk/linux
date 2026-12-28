// SPDX-License-Identifier: GPL-2.0-only
/*
 * G90 handheld gamepad driver
 *
 * The G90 (RK3128) wires its controls as:
 *   - 18 buttons on individual active-low GPIOs,
 *   - two analog sticks behind a 2-bit GPIO mux that feeds a single SARADC
 *     channel (the stock DT advertises four channels, but only channel 2 is
 *     wired and the mux selects between left/right X and Y),
 *   - one RGB LED on three plain GPIOs.
 *
 * This is a clean-room reimplementation of the vendor "micro,gamepad" driver
 * (drivers/input/joystick/udt_joystick.c in the stock 5.10 tree).  See
 * docs/gamepad-driver-re.md for the reconstructed vendor behaviour.
 *
 * Differences from the vendor driver, on purpose:
 *   - keys and sticks share one polled input device instead of 18 per-key
 *     IRQs plus a polled device plus a second "udt_keyboard" device;
 *   - the LED is a standard multicolor LED class device, with the legacy
 *     led_ctrl attribute kept on top for the stock userspace;
 *   - no anti-tamper, no usermode helper, no rk_anti/first_start attributes;
 *   - axis values are scaled to the same 0..18 steps as the vendor driver but
 *     with flat = 0 (the vendor's flat = 9 is metadata-only and misleading).
 */

#include <linux/delay.h>
#include <linux/device.h>
#include <linux/gpio/consumer.h>
#include <linux/iio/consumer.h>
#include <linux/input.h>
#include <linux/led-class-multicolor.h>
#include <linux/leds.h>
#include <linux/minmax.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>

#define G90_MAX_KEYS		32
#define G90_NUM_LEDS		3
#define G90_NUM_AXES		4
#define G90_AXIS_MIN		0
#define G90_AXIS_MAX		18
#define G90_AXIS_CENTER		9
#define G90_DPAD_HIGH		13	/* > 13 => one direction */
#define G90_DPAD_LOW		4	/* <= 4 => the other */
#define G90_LED_LOOP_MS		1000
#define G90_DEFAULT_POLL_MS	20
#define G90_DEFAULT_DEBOUNCE	2
#define G90_DEFAULT_FULL_MV	3300

/* Recovered from the vendor key map table at 0xc0c8da8c. */
static const u16 g90_default_keycodes[] = {
	BTN_TR, BTN_TR2, BTN_TL, BTN_TL2,
	BTN_SOUTH, BTN_EAST, BTN_NORTH, BTN_WEST,
	BTN_DPAD_LEFT, BTN_DPAD_RIGHT, BTN_DPAD_UP, BTN_DPAD_DOWN,
	BTN_SELECT, BTN_START, KEY_F10, KEY_VOLUMEDOWN,
	BTN_THUMBL, BTN_THUMBR,
};

struct g90_key {
	struct gpio_desc *gpiod;
	u16 code;
	bool state;
	unsigned int stable;
};

/* One entry per mux state (bit 0 = mux-gpios[0], bit 1 = mux-gpios[1]). */
struct g90_axis {
	u16 code;
	bool invert;
	u16 dpad_neg;
	u16 dpad_pos;
};

static const struct g90_axis g90_axes[G90_NUM_AXES] = {
	[0] = { .code = ABS_Y,  .invert = true,  .dpad_neg = BTN_DPAD_UP,    .dpad_pos = BTN_DPAD_DOWN },
	[1] = { .code = ABS_X,  .invert = false, .dpad_neg = BTN_DPAD_LEFT,  .dpad_pos = BTN_DPAD_RIGHT },
	[2] = { .code = ABS_RX, .invert = false, .dpad_neg = 0,              .dpad_pos = 0 },
	[3] = { .code = ABS_RY, .invert = false, .dpad_neg = 0,              .dpad_pos = 0 },
};

static const u8 g90_led_colors[8][G90_NUM_LEDS] = {
	{ 0,   0,   0   },	/* off */
	{ 255, 0,   0   },	/* red */
	{ 0,   255, 0   },	/* green */
	{ 0,   0,   255 },	/* blue */
	{ 255, 255, 0   },	/* yellow */
	{ 0,   255, 255 },	/* cyan */
	{ 255, 0,   255 },	/* purple */
	{ 255, 255, 255 },	/* white */
};

static const char *const g90_led_names[8] = {
	"off", "red", "green", "blue", "yellow", "cyan", "purple", "white",
};

struct g90_gamepad {
	struct device *dev;
	struct input_dev *input;
	struct iio_channel *adc;
	struct gpio_descs *mux;
	struct gpio_desc *mux_legacy[2];

	struct g90_key keys[G90_MAX_KEYS];
	unsigned int nkeys;
	unsigned int poll_ms;
	unsigned int debounce;
	unsigned int full_mv;
	bool axis_to_dpad;
	u16 last_dpad[2];	/* indexed by ABS_X / ABS_Y slot */

	struct mutex lock;	/* protects input state and LED mode */

	struct led_classdev_mc mc;
	struct mc_subled subled[G90_NUM_LEDS];
	struct gpio_desc *led_gpio[G90_NUM_LEDS];
	struct delayed_work led_work;
	unsigned int led_mode;
	unsigned int led_step;
	bool led_work_armed;
	bool led_ready;
};

/* ------------------------------------------------------------------ */
/* LED                                                                 */
/* ------------------------------------------------------------------ */

static int g90_led_brightness_set(struct led_classdev *cdev,
				  enum led_brightness brightness)
{
	struct g90_gamepad *g = container_of(cdev, struct g90_gamepad,
					     mc.led_cdev);
	int i;

	led_mc_calc_color_components(&g->mc, brightness);

	for (i = 0; i < G90_NUM_LEDS; i++)
		gpiod_set_value_cansleep(g->led_gpio[i],
					 g->subled[i].brightness > 0);

	return 0;
}

static void __g90_led_show_color(struct g90_gamepad *g, unsigned int mode)
{
	int i;

	for (i = 0; i < G90_NUM_LEDS; i++)
		g->subled[i].intensity = g90_led_colors[mode][i];

	/* Write synchronously; avoid leaving LED core work queued on suspend. */
	led_set_brightness_sync(&g->mc.led_cdev, g->mc.led_cdev.brightness);
}

static void g90_led_work(struct work_struct *work)
{
	struct g90_gamepad *g = container_of(work, struct g90_gamepad,
					     led_work.work);

	mutex_lock(&g->lock);
	if (g->led_mode != ARRAY_SIZE(g90_led_colors)) {
		mutex_unlock(&g->lock);
		return;
	}

	/*
	 * The vendor loop only cycles the seven lit colours; "off" is a
	 * separate static mode and is never part of the animation.
	 */
	g->led_step = g->led_step % 7 + 1;
	__g90_led_show_color(g, g->led_step);
	if (g->led_mode == ARRAY_SIZE(g90_led_colors)) {
		g->led_work_armed = true;
		schedule_delayed_work(&g->led_work,
				      msecs_to_jiffies(G90_LED_LOOP_MS));
	}
	mutex_unlock(&g->lock);
}

static void __g90_led_set_mode_locked(struct g90_gamepad *g, unsigned int mode)
{
	g->led_mode = mode;

	if (mode == ARRAY_SIZE(g90_led_colors)) {	/* "loop" */
		g->led_step = 0;
		if (!g->led_work_armed) {
			g->led_work_armed = true;
			schedule_delayed_work(&g->led_work,
					      msecs_to_jiffies(G90_LED_LOOP_MS));
		}
		return;
	}

	g->led_step = mode;
	__g90_led_show_color(g, mode);
}

static int g90_led_set_mode(struct g90_gamepad *g, unsigned int mode)
{
	if (mode > ARRAY_SIZE(g90_led_colors))
		return -EINVAL;

	/*
	 * Stop a pending loop first: the work function checks led_mode under
	 * the same lock, so once it has been switched to a static colour it
	 * cannot reschedule itself.
	 */
	mutex_lock(&g->lock);
	g->led_mode = mode;
	g->led_work_armed = false;
	mutex_unlock(&g->lock);

	if (mode != ARRAY_SIZE(g90_led_colors))
		cancel_delayed_work_sync(&g->led_work);

	mutex_lock(&g->lock);
	__g90_led_set_mode_locked(g, mode);
	mutex_unlock(&g->lock);
	return 0;
}

static void g90_led_stop(void *data)
{
	struct g90_gamepad *g = data;
	int i;

	mutex_lock(&g->lock);
	g->led_mode = 0;
	g->led_work_armed = false;
	mutex_unlock(&g->lock);
	cancel_delayed_work_sync(&g->led_work);
	flush_work(&g->mc.led_cdev.set_brightness_work);

	for (i = 0; i < G90_NUM_LEDS; i++)
		gpiod_set_value_cansleep(g->led_gpio[i], 0);
}

/* ------------------------------------------------------------------ */
/* sysfs compatibility attributes                                      */
/* ------------------------------------------------------------------ */

static ssize_t axis_to_dpad_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);

	if (!g)
		return -ENODEV;

	return sysfs_emit(buf, "%d\n", g->axis_to_dpad);
}

static ssize_t axis_to_dpad_store(struct device *dev,
				  struct device_attribute *attr,
				  const char *buf, size_t count)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);
	struct input_dev *input;
	bool enable;
	int ret;

	if (!g || !g->input)
		return -ENODEV;

	input = g->input;

	ret = kstrtobool(buf, &enable);
	if (ret)
		return ret;

	if (enable == g->axis_to_dpad)
		return count;

	mutex_lock(&g->lock);

	/* Release any dpad key the sticks may be holding. */
	if (g->last_dpad[0]) {
		input_event(input, EV_KEY, g->last_dpad[0], 0);
		g->last_dpad[0] = 0;
	}
	if (g->last_dpad[1]) {
		input_event(input, EV_KEY, g->last_dpad[1], 0);
		g->last_dpad[1] = 0;
	}
	input_event(input, EV_SYN, SYN_REPORT, 0);

	g->axis_to_dpad = enable;
	mutex_unlock(&g->lock);

	return count;
}
static DEVICE_ATTR_RW(axis_to_dpad);

static ssize_t led_ctrl_show(struct device *dev,
			     struct device_attribute *attr, char *buf)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);

	if (!g)
		return -ENODEV;

	if (g->led_mode < ARRAY_SIZE(g90_led_colors))
		return sysfs_emit(buf, "%s\n", g90_led_names[g->led_mode]);

	return sysfs_emit(buf, "loop\n");
}

static ssize_t led_ctrl_store(struct device *dev,
			      struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);
	char cmd[16];
	int i, ret;

	if (!g || !g->led_ready)
		return -ENODEV;

	if (count >= sizeof(cmd))
		return -EINVAL;

	memcpy(cmd, buf, count);
	cmd[count] = '\0';
	strim(cmd);

	for (i = 0; i < ARRAY_SIZE(g90_led_colors); i++) {
		if (!strcmp(cmd, g90_led_names[i])) {
			ret = g90_led_set_mode(g, i);
			return ret ? ret : count;
		}
	}

	if (!strcmp(cmd, "loop")) {
		ret = g90_led_set_mode(g, ARRAY_SIZE(g90_led_colors));
		return ret ? ret : count;
	}

	/* Unknown strings are ignored, as in the vendor driver. */
	return count;
}
static DEVICE_ATTR_RW(led_ctrl);

static struct attribute *g90_attrs[] = {
	&dev_attr_led_ctrl.attr,
	&dev_attr_axis_to_dpad.attr,
	NULL,
};
ATTRIBUTE_GROUPS(g90);

/* ------------------------------------------------------------------ */
/* stick -> axis / dpad                                                */
/* ------------------------------------------------------------------ */

/*
 * SARADC millivolts -> 0..18 with 9 as centre, exactly like the vendor
 * adc_val_to_axis():
 *   <= 400 mV -> 0, 401..1400 -> 1..8, 1401..1899 -> 9,
 *   1900..2899 -> 10..17, > 2899 -> 18.
 */
static int g90_adc_to_axis(int mv)
{
	if (mv <= 400)
		return 0;
	if (mv < 1401)
		return 1 + (mv - 401) / 125;
	if (mv < 1900)
		return G90_AXIS_CENTER;
	if (mv < 2900)
		return 10 + (mv - 1900) / 125;
	return G90_AXIS_MAX;
}

static struct gpio_desc *g90_mux_gpiod(struct g90_gamepad *g, unsigned int i)
{
	return g->mux ? g->mux->desc[i] : g->mux_legacy[i];
}

static void g90_set_mux(struct g90_gamepad *g, unsigned int idx)
{
	/*
	 * The vendor driver wrote raw GPIO levels and ignored the active-low
	 * flags on the legacy rocker-gpios properties; keep using raw values
	 * so both the new and stock DT bindings select the same mux input.
	 */
	gpiod_set_raw_value_cansleep(g90_mux_gpiod(g, 0), idx & 1);
	gpiod_set_raw_value_cansleep(g90_mux_gpiod(g, 1), !!(idx & 2));
	/* Let the analog mux and the sample-and-hold settle. */
	usleep_range(50, 100);
}

static void g90_report_dpad(struct g90_gamepad *g, struct input_dev *input,
			    int slot, u16 neg, u16 pos, int value)
{
	u16 want = 0;
	u16 *last = &g->last_dpad[slot];

	if (value > G90_DPAD_HIGH)
		want = pos;
	else if (value <= G90_DPAD_LOW)
		want = neg;

	if (want == *last)
		return;

	if (*last)
		input_event(input, EV_KEY, *last, 0);
	if (want)
		input_event(input, EV_KEY, want, 1);
	*last = want;
}

static void g90_poll_axes(struct g90_gamepad *g, struct input_dev *input)
{
	int i;

	for (i = 0; i < G90_NUM_AXES; i++) {
		const struct g90_axis *axis = &g90_axes[i];
		int mv, value;

		g90_set_mux(g, i);

		if (iio_read_channel_processed(g->adc, &mv) < 0)
			continue;

		if (axis->invert)
			mv = max(0, (int)g->full_mv - mv);

		value = g90_adc_to_axis(mv);

		if (g->axis_to_dpad) {
			int slot;

			if (axis->code == ABS_X)
				slot = 0;
			else if (axis->code == ABS_Y)
				slot = 1;
			else
				continue;

			g90_report_dpad(g, input, slot, axis->dpad_neg,
					axis->dpad_pos, value);
		} else {
			input_event(input, EV_ABS, axis->code, value);
		}
	}
}

/* ------------------------------------------------------------------ */
/* keys                                                                */
/* ------------------------------------------------------------------ */

static void g90_poll_keys(struct g90_gamepad *g, struct input_dev *input)
{
	unsigned int i;

	for (i = 0; i < g->nkeys; i++) {
		struct g90_key *key = &g->keys[i];
		bool pressed = gpiod_get_value_cansleep(key->gpiod);

		if (pressed == key->state) {
			key->stable = 0;
			continue;
		}

		if (++key->stable < g->debounce)
			continue;

		key->state = pressed;
		key->stable = 0;
		input_event(input, EV_KEY, key->code, pressed);
	}
}

static void g90_poll(struct input_dev *input)
{
	struct g90_gamepad *g = input_get_drvdata(input);

	mutex_lock(&g->lock);
	g90_poll_keys(g, input);
	g90_poll_axes(g, input);
	input_event(input, EV_SYN, SYN_REPORT, 0);
	mutex_unlock(&g->lock);
}

/* ------------------------------------------------------------------ */
/* probe / remove                                                      */
/* ------------------------------------------------------------------ */

static int g90_get_mux(struct g90_gamepad *g)
{
	struct device *dev = g->dev;
	struct gpio_desc *d0, *d1;

	g->mux = devm_gpiod_get_array_optional(dev, "mux", GPIOD_OUT_LOW);
	if (IS_ERR(g->mux))
		return dev_err_probe(dev, PTR_ERR(g->mux),
				     "failed to get mux GPIOs\n");

	if (g->mux) {
		if (g->mux->ndescs != 2)
			return dev_err_probe(dev, -EINVAL,
					     "mux-gpios must have 2 entries\n");
		return 0;
	}

	/* Legacy binding: rocker-gpios / rocker1-gpios. */
	d0 = devm_gpiod_get_optional(dev, "rocker", GPIOD_OUT_LOW);
	if (IS_ERR(d0))
		return dev_err_probe(dev, PTR_ERR(d0),
				     "failed to get rocker-gpios\n");
	d1 = devm_gpiod_get_optional(dev, "rocker1", GPIOD_OUT_LOW);
	if (IS_ERR(d1))
		return dev_err_probe(dev, PTR_ERR(d1),
				     "failed to get rocker1-gpios\n");

	if (!d0 || !d1)
		return dev_err_probe(dev, -EINVAL,
				     "no stick mux GPIOs described\n");

	g->mux_legacy[0] = d0;
	g->mux_legacy[1] = d1;

	return 0;
}

static int g90_probe_keys(struct g90_gamepad *g)
{
	struct device *dev = g->dev;
	int count, i, ret;
	u32 raw_codes[G90_MAX_KEYS];
	u16 keycodes[G90_MAX_KEYS];
	unsigned int j;

	count = gpiod_count(dev, "key");
	if (count < 0)
		return dev_err_probe(dev, count, "failed to count key-gpios\n");
	if (count == 0 || count > G90_MAX_KEYS)
		return dev_err_probe(dev, -EINVAL, "unsupported key count %d\n",
				     count);

	g->nkeys = count;

	ret = device_property_read_u32_array(dev, "linux,keycodes",
					     raw_codes, count);
	if (ret) {
		if (count != ARRAY_SIZE(g90_default_keycodes))
			return dev_err_probe(dev, -EINVAL,
					     "need %zu linux,keycodes\n",
					     ARRAY_SIZE(g90_default_keycodes));
		for (j = 0; j < ARRAY_SIZE(g90_default_keycodes); j++)
			keycodes[j] = g90_default_keycodes[j];
	} else {
		for (j = 0; j < count; j++) {
			if (raw_codes[j] == 0 || raw_codes[j] > KEY_MAX)
				return dev_err_probe(dev, -EINVAL,
						     "invalid keycode %u\n",
						     raw_codes[j]);
			keycodes[j] = raw_codes[j];
		}
	}

	for (i = 0; i < count; i++) {
		struct g90_key *key = &g->keys[i];

		key->gpiod = devm_gpiod_get_index(dev, "key", i, GPIOD_IN);
		if (IS_ERR(key->gpiod))
			return dev_err_probe(dev, PTR_ERR(key->gpiod),
					     "failed to get key %u\n", i);

		key->code = keycodes[i];
		key->state = false;
		key->stable = 0;
	}

	return 0;
}

static int g90_probe_led(struct g90_gamepad *g)
{
	struct device *dev = g->dev;
	struct led_init_data init = {};
	int i, ret;

	g->led_gpio[0] = devm_gpiod_get(dev, "red", GPIOD_OUT_LOW);
	if (IS_ERR(g->led_gpio[0]))
		return dev_err_probe(dev, PTR_ERR(g->led_gpio[0]),
				     "failed to get red-gpios\n");

	g->led_gpio[1] = devm_gpiod_get(dev, "green", GPIOD_OUT_LOW);
	if (IS_ERR(g->led_gpio[1]))
		return dev_err_probe(dev, PTR_ERR(g->led_gpio[1]),
				     "failed to get green-gpios\n");

	g->led_gpio[2] = devm_gpiod_get(dev, "blue", GPIOD_OUT_LOW);
	if (IS_ERR(g->led_gpio[2]))
		return dev_err_probe(dev, PTR_ERR(g->led_gpio[2]),
				     "failed to get blue-gpios\n");

	g->subled[0].color_index = LED_COLOR_ID_RED;
	g->subled[1].color_index = LED_COLOR_ID_GREEN;
	g->subled[2].color_index = LED_COLOR_ID_BLUE;

	for (i = 0; i < G90_NUM_LEDS; i++) {
		g->subled[i].channel = i;
		g->subled[i].intensity = 0;
	}

	g->mc.num_colors = G90_NUM_LEDS;
	g->mc.subled_info = g->subled;
	g->mc.led_cdev.max_brightness = 255;
	g->mc.led_cdev.brightness = 255;
	g->mc.led_cdev.brightness_set_blocking = g90_led_brightness_set;
	g->mc.led_cdev.default_trigger = NULL;

	INIT_DELAYED_WORK(&g->led_work, g90_led_work);

	init.devicename = "g90";
	init.default_label = "rgb";

	ret = devm_led_classdev_multicolor_register_ext(dev, &g->mc, &init);
	if (ret)
		return dev_err_probe(dev, ret, "failed to register LED\n");

	/* Must be added after the LED class device so it runs first on teardown. */
	ret = devm_add_action_or_reset(dev, g90_led_stop, g);
	if (ret)
		return ret;

	/* Start in loop mode, like the vendor driver's initial led_mode = 8. */
	ret = g90_led_set_mode(g, ARRAY_SIZE(g90_led_colors));
	if (ret)
		return ret;

	g->led_ready = true;

	return 0;
}

static int g90_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct g90_gamepad *g;
	struct input_dev *input;
	u32 val;
	int ret, i;

	g = devm_kzalloc(dev, sizeof(*g), GFP_KERNEL);
	if (!g)
		return -ENOMEM;

	g->dev = dev;
	mutex_init(&g->lock);
	platform_set_drvdata(pdev, g);

	g->full_mv = G90_DEFAULT_FULL_MV;
	g->axis_to_dpad = false;

	if (device_property_read_u32(dev, "poll-interval-ms", &g->poll_ms) &&
	    device_property_read_u32(dev, "poll-interval", &g->poll_ms))
		g->poll_ms = G90_DEFAULT_POLL_MS;
	if (!g->poll_ms)
		g->poll_ms = G90_DEFAULT_POLL_MS;

	if (device_property_read_u32(dev, "debounce-samples", &g->debounce)) {
		u32 debounce_ms;

		if (!device_property_read_u32(dev, "debounce-interval",
					      &debounce_ms))
			g->debounce = max(1U, (debounce_ms + g->poll_ms - 1) /
					     g->poll_ms);
		else
			g->debounce = G90_DEFAULT_DEBOUNCE;
	}
	if (!g->debounce)
		g->debounce = G90_DEFAULT_DEBOUNCE;

	ret = device_property_read_u32(dev, "g90,full-scale-mv", &g->full_mv);
	if (ret &&
	    !device_property_read_u32(dev, "keyup-threshold-microvolt", &val) &&
	    val)
		g->full_mv = val / 1000;

	g->axis_to_dpad = device_property_read_bool(dev, "g90,axis-to-dpad");

	g->adc = devm_iio_channel_get(dev, "sticks");
	if (IS_ERR(g->adc) && PTR_ERR(g->adc) == -ENODEV) {
		/* Stock DT calls the single used channel "button2". */
		g->adc = devm_iio_channel_get(dev, "button2");
	}
	if (IS_ERR(g->adc))
		return dev_err_probe(dev, PTR_ERR(g->adc),
				     "failed to get stick ADC channel\n");

	{
		enum iio_chan_type type;

		ret = iio_get_channel_type(g->adc, &type);
		if (ret < 0)
			return ret;
		if (type != IIO_VOLTAGE)
			return dev_err_probe(dev, -EINVAL,
					     "stick channel is not IIO_VOLTAGE (%d)\n",
					     type);
	}

	ret = g90_get_mux(g);
	if (ret)
		return ret;

	ret = g90_probe_keys(g);
	if (ret)
		return ret;

	ret = g90_probe_led(g);
	if (ret)
		return ret;

	input = devm_input_allocate_device(dev);
	if (!input)
		return -ENOMEM;

	g->input = input;
	input_set_drvdata(input, g);

	input->name = "g90-gamepad";
	input->dev.parent = dev;
	input->id.bustype = BUS_HOST;
	input->id.vendor = 0x0001;
	input->id.product = 0x0001;
	input->id.version = 0x0100;

	ret = input_setup_polling(input, g90_poll);
	if (ret)
		return dev_err_probe(dev, ret, "failed to set up polling\n");
	input_set_poll_interval(input, g->poll_ms);

	for (i = 0; i < g->nkeys; i++)
		input_set_capability(input, EV_KEY, g->keys[i].code);

	input_set_capability(input, EV_KEY, BTN_DPAD_UP);
	input_set_capability(input, EV_KEY, BTN_DPAD_DOWN);
	input_set_capability(input, EV_KEY, BTN_DPAD_LEFT);
	input_set_capability(input, EV_KEY, BTN_DPAD_RIGHT);

	for (i = 0; i < G90_NUM_AXES; i++)
		input_set_abs_params(input, g90_axes[i].code,
				     G90_AXIS_MIN, G90_AXIS_MAX, 0, 0);

	ret = input_register_device(input);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to register input device\n");

	dev_info(dev, "%u keys, %u axes, poll %u ms, debounce %u\n",
		 g->nkeys, G90_NUM_AXES, g->poll_ms, g->debounce);

	return 0;
}

static int g90_suspend(struct device *dev)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);

	cancel_delayed_work_sync(&g->led_work);
	flush_work(&g->mc.led_cdev.set_brightness_work);
	gpiod_set_value_cansleep(g->led_gpio[0], 0);
	gpiod_set_value_cansleep(g->led_gpio[1], 0);
	gpiod_set_value_cansleep(g->led_gpio[2], 0);

	return 0;
}

static int g90_resume(struct device *dev)
{
	struct g90_gamepad *g = dev_get_drvdata(dev);

	/* Preserve a user-requested LED off state via the standard LED class. */
	if (!g->mc.led_cdev.brightness)
		return 0;

	return g90_led_set_mode(g, g->led_mode);
}

static DEFINE_SIMPLE_DEV_PM_OPS(g90_pm_ops, g90_suspend, g90_resume);

static const struct of_device_id g90_of_match[] = {
	{ .compatible = "g90,gamepad" },
	{ .compatible = "micro,gamepad" },	/* stock vendor DTB */
	{ }
};
MODULE_DEVICE_TABLE(of, g90_of_match);

static struct platform_driver g90_driver = {
	.probe = g90_probe,
	.driver = {
		.name = "g90-gamepad",
		.of_match_table = g90_of_match,
		.pm = &g90_pm_ops,
		.dev_groups = g90_groups,
	},
};
module_platform_driver(g90_driver);

MODULE_AUTHOR("G90 mainline port");
MODULE_DESCRIPTION("G90 handheld gamepad (GPIO keys + muxed SARADC sticks + RGB LED)");
MODULE_LICENSE("GPL");
