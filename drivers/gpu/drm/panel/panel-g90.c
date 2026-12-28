// SPDX-License-Identifier: GPL-2.0+
/*
 * G90 RK3128 handheld 600x1024 MIPI-DSI panel.
 *
 * The stock DTB describes the panel as "simple-panel-dsi" and carries the
 * panel power-on sequence as a "panel-init-sequence" property.  Upstream
 * panel-simple does not support that property, and the panel is not
 * identified by a vendor compatible string, so keep the recovered sequence
 * and timings in this small board specific panel driver.
 */

#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/regulator/consumer.h>

#include <video/mipi_display.h>

#include <drm/drm_mipi_dsi.h>
#include <drm/drm_modes.h>
#include <drm/drm_of.h>
#include <drm/drm_panel.h>

struct g90_panel {
	struct drm_panel panel;
	struct mipi_dsi_device *dsi;
	struct regulator *power;
	struct gpio_desc *reset;
	enum drm_panel_orientation orientation;
};

static inline struct g90_panel *panel_to_g90(struct drm_panel *panel)
{
	return container_of(panel, struct g90_panel, panel);
}

/*
 * Raw sequence recovered from the stock DTB "panel-init-sequence" property.
 * Each command is encoded as [ MIPI DSI data type, delay in ms, length,
 * payload... ].  mipi_dsi_dcs_write_buffer() selects the short or long DCS
 * packet type based on the payload length, matching the encoded data type.
 */
static const u8 g90_panel_init_seq[] = {
	0x39, 0x00, 0x04, 0xb9, 0xf1, 0x12, 0x84, 0x39, 0x00, 0x0b, 0xb1, 0x22,
	0x54, 0x23, 0x32, 0x32, 0x33, 0x77, 0x04, 0xdb, 0x0c, 0x39, 0x00, 0x03,
	0xb2, 0x00, 0x0c, 0x39, 0x00, 0x09, 0xb3, 0x00, 0x00, 0x00, 0x00, 0x28,
	0x28, 0x28, 0x28, 0x15, 0x00, 0x02, 0xb4, 0xa0, 0x39, 0x00, 0x03, 0xb5,
	0x09, 0x09, 0x39, 0x00, 0x03, 0xb6, 0x78, 0x78, 0x39, 0x00, 0x05, 0xb8,
	0xa6, 0x23, 0xf0, 0x13, 0x39, 0x00, 0x1c, 0xba, 0x33, 0x81, 0x05, 0xf9,
	0x0e, 0x0e, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x25,
	0x00, 0x90, 0x0a, 0x00, 0x00, 0x01, 0x4f, 0x01, 0x00, 0x00, 0x37, 0x15,
	0x00, 0x02, 0xbc, 0x47, 0x39, 0x00, 0x04, 0xbf, 0x02, 0x10, 0x00, 0x39,
	0x00, 0x0a, 0xc0, 0x73, 0x73, 0x50, 0x50, 0x00, 0x00, 0x12, 0x70, 0x00,
	0x39, 0x00, 0x0b, 0xc7, 0xb8, 0x00, 0x02, 0x04, 0x1a, 0x04, 0x32, 0x01,
	0x01, 0x04, 0x15, 0x00, 0x02, 0xcc, 0x0b, 0x39, 0x00, 0x23, 0xe0, 0x00,
	0x02, 0x03, 0x23, 0x3b, 0x3f, 0x2e, 0x2a, 0x05, 0x09, 0x0c, 0x10, 0x11,
	0x0f, 0x11, 0x12, 0x19, 0x00, 0x02, 0x03, 0x23, 0x3b, 0x3f, 0x2e, 0x2a,
	0x05, 0x09, 0x0c, 0x10, 0x11, 0x0f, 0x11, 0x12, 0x19, 0x39, 0x00, 0x0c,
	0xe3, 0x07, 0x07, 0x0b, 0x0b, 0x0b, 0x0b, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x39, 0x00, 0x40, 0xe9, 0x02, 0x00, 0x01, 0x04, 0x0e, 0x80, 0x81, 0x12,
	0x31, 0x23, 0x4f, 0x03, 0x80, 0x81, 0x37, 0x08, 0x00, 0x04, 0x08, 0x00,
	0x00, 0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x88, 0x94, 0xf8, 0x13,
	0x57, 0x18, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x94, 0xf8, 0x02, 0x46,
	0x08, 0x88, 0x88, 0x88, 0x88, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
	0x81, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x39, 0x00, 0x40, 0xea, 0x01,
	0x10, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88,
	0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88,
	0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x23, 0x00, 0x00,
	0x00, 0x00, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x04, 0x11, 0x12, 0x30, 0x30, 0x80, 0x81, 0x50, 0x80, 0x81, 0x00,
	0x01, 0x06, 0x05, 0xfa, 0x01, 0x11, 0x05, 0x14, 0x01, 0x29,
};

static int g90_panel_init(struct g90_panel *ctx)
{
	struct mipi_dsi_multi_context dsi_ctx = { .dsi = ctx->dsi };
	const u8 *p = g90_panel_init_seq;
	size_t left = sizeof(g90_panel_init_seq);

	while (left >= 3) {
		u8 dtype = p[0];
		u8 wait = p[1];
		u8 len = p[2];

		if (len + 3 > left) {
			dev_err(&ctx->dsi->dev,
				"truncated panel init sequence\n");
			return -EINVAL;
		}

		p += 3;
		left -= 3;

		switch (dtype) {
		case MIPI_DSI_DCS_SHORT_WRITE:
		case MIPI_DSI_DCS_SHORT_WRITE_PARAM:
		case MIPI_DSI_DCS_LONG_WRITE:
			mipi_dsi_dcs_write_buffer_multi(&dsi_ctx, p, len);
			break;
		default:
			dev_err(&ctx->dsi->dev,
				"unsupported DSI init command type 0x%02x\n",
				dtype);
			return -EINVAL;
		}

		if (wait)
			mipi_dsi_msleep(&dsi_ctx, wait);

		p += len;
		left -= len;
	}

	return dsi_ctx.accum_err;
}

static int g90_panel_prepare(struct drm_panel *panel)
{
	struct g90_panel *ctx = panel_to_g90(panel);
	int ret;

	ret = regulator_enable(ctx->power);
	if (ret)
		return ret;

	msleep(20);
	gpiod_set_value_cansleep(ctx->reset, 1);
	msleep(20);
	gpiod_set_value_cansleep(ctx->reset, 0);
	msleep(20);

	ret = g90_panel_init(ctx);
	if (ret) {
		dev_err(&ctx->dsi->dev, "failed to initialize panel: %d\n", ret);
		gpiod_set_value_cansleep(ctx->reset, 1);
		regulator_disable(ctx->power);
	}

	return ret;
}

static int g90_panel_enable(struct drm_panel *panel)
{
	msleep(120);
	return 0;
}

static int g90_panel_disable(struct drm_panel *panel)
{
	msleep(20);
	return 0;
}

static int g90_panel_unprepare(struct drm_panel *panel)
{
	struct g90_panel *ctx = panel_to_g90(panel);

	gpiod_set_value_cansleep(ctx->reset, 1);
	regulator_disable(ctx->power);
	msleep(20);

	return 0;
}

static const struct drm_display_mode g90_panel_mode = {
	.clock		= 43200,
	.hdisplay	= 600,
	.hsync_start	= 600 + 40,
	.hsync_end	= 600 + 40 + 20,
	.htotal		= 600 + 40 + 20 + 20,
	.vdisplay	= 1024,
	.vsync_start	= 1024 + 24,
	.vsync_end	= 1024 + 24 + 4,
	.vtotal		= 1024 + 24 + 4 + 8,
	.flags		= DRM_MODE_FLAG_NHSYNC | DRM_MODE_FLAG_NVSYNC,
	.width_mm	= 153,
	.height_mm	= 85,
};

static int g90_panel_get_modes(struct drm_panel *panel,
			       struct drm_connector *connector)
{
	struct g90_panel *ctx = panel_to_g90(panel);
	struct drm_display_mode *mode;

	mode = drm_mode_duplicate(connector->dev, &g90_panel_mode);
	if (!mode)
		return -ENOMEM;

	drm_mode_set_name(mode);
	mode->type = DRM_MODE_TYPE_DRIVER | DRM_MODE_TYPE_PREFERRED;

	connector->display_info.width_mm = mode->width_mm;
	connector->display_info.height_mm = mode->height_mm;
	drm_connector_set_panel_orientation(connector, ctx->orientation);
	drm_mode_probed_add(connector, mode);

	return 1;
}

static enum drm_panel_orientation g90_panel_get_orientation(struct drm_panel *panel)
{
	struct g90_panel *ctx = panel_to_g90(panel);

	return ctx->orientation;
}

static const struct drm_panel_funcs g90_panel_funcs = {
	.prepare	= g90_panel_prepare,
	.enable		= g90_panel_enable,
	.disable	= g90_panel_disable,
	.unprepare	= g90_panel_unprepare,
	.get_modes	= g90_panel_get_modes,
	.get_orientation = g90_panel_get_orientation,
};

static int g90_panel_probe(struct mipi_dsi_device *dsi)
{
	struct device *dev = &dsi->dev;
	struct g90_panel *ctx;
	int ret;

	ctx = devm_drm_panel_alloc(dev, struct g90_panel, panel,
				   &g90_panel_funcs, DRM_MODE_CONNECTOR_DSI);
	if (IS_ERR(ctx))
		return PTR_ERR(ctx);

	ret = drm_of_get_panel_orientation(dev->of_node, &ctx->orientation);
	if (ret < 0)
		return dev_err_probe(dev, ret, "failed to get panel orientation\n");

	ctx->power = devm_regulator_get(dev, "power");
	if (IS_ERR(ctx->power))
		return dev_err_probe(dev, PTR_ERR(ctx->power),
				     "failed to get power supply\n");

	ctx->reset = devm_gpiod_get(dev, "reset", GPIOD_OUT_HIGH);
	if (IS_ERR(ctx->reset))
		return dev_err_probe(dev, PTR_ERR(ctx->reset),
				     "failed to get reset GPIO\n");

	mipi_dsi_set_drvdata(dsi, ctx);
	ctx->dsi = dsi;

	dsi->lanes = 4;
	dsi->format = MIPI_DSI_FMT_RGB888;
	dsi->mode_flags = MIPI_DSI_MODE_VIDEO | MIPI_DSI_MODE_VIDEO_BURST |
			  MIPI_DSI_MODE_NO_EOT_PACKET | MIPI_DSI_MODE_LPM;

	ret = drm_panel_of_backlight(&ctx->panel);
	if (ret)
		return ret;

	ret = devm_drm_panel_add(dev, &ctx->panel);
	if (ret)
		return ret;

	ret = devm_mipi_dsi_attach(dev, dsi);
	if (ret < 0 && ret != -EPROBE_DEFER)
		dev_err(dev, "failed to attach DSI panel: %d\n", ret);

	return ret;
}

static const struct of_device_id g90_panel_of_match[] = {
	{ .compatible = "g90,g90-panel" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, g90_panel_of_match);

static struct mipi_dsi_driver g90_panel_driver = {
	.driver = {
		.name = "panel-g90",
		.of_match_table = g90_panel_of_match,
	},
	.probe = g90_panel_probe,
};
module_mipi_dsi_driver(g90_panel_driver);

MODULE_DESCRIPTION("G90 RK3128 handheld MIPI-DSI panel driver");
MODULE_LICENSE("GPL");
