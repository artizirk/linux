// SPDX-License-Identifier: GPL-2.0-only
/*
 * Support for Marvell's Cryptographic Engine and Security Accelerator (CESA)
 * that can be found on the following platform: Orion, Kirkwood, Armada. This
 * driver supports the TDMA engine on platforms on which it is available.
 *
 * Author: Boris Brezillon <boris.brezillon@free-electrons.com>
 * Author: Arnaud Ebalard <arno@natisbad.org>
 *
 * This work is based on an initial version written by
 * Sebastian Andrzej Siewior < sebastian at breakpoint dot cc >
 */

#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/genalloc.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/kthread.h>
#include <linux/mbus.h>
#include <linux/minmax.h>
#include <linux/platform_device.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/module.h>
#include <linux/clk.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/of_irq.h>

#include "cesa.h"

/* Limit of the crypto queue before reaching the backlog */
#define CESA_CRYPTO_DEFAULT_MAX_QLEN 256

struct mv_cesa_dev *cesa_dev;

struct crypto_async_request *
mv_cesa_dequeue_req_locked(struct mv_cesa_engine *engine,
			   struct crypto_async_request **backlog)
{
	*backlog = crypto_get_backlog(&engine->queue);

	return crypto_dequeue_request(&engine->queue);
}

void mv_cesa_engine_enqueue_done_locked(struct mv_cesa_engine *engine,
				      struct crypto_async_request *req,
				      int res, bool is_backlog)
{
	unsigned int head = engine->done_head;

	engine->done_ring[head].req = req;
	engine->done_ring[head].res = res;
	engine->done_ring[head].is_backlog = is_backlog;
	engine->done_head = (head + 1) & CESA_DONE_RING_MASK;
}

static void mv_cesa_rearm_engine_locked(struct mv_cesa_engine *engine)
{
	struct crypto_async_request *req = NULL, *backlog = NULL;
	struct mv_cesa_ctx *ctx;

	if (engine->req)
		return;

	if (unlikely(mv_cesa_done_ring_free(engine) < 2 * CESA_MAX_CHAIN_REQS)) {
		engine->rearm_deferred = true;
		return;
	}

	engine->rearm_deferred = false;
	req = mv_cesa_dequeue_req_locked(engine, &backlog);
	engine->req = req;

	if (!req)
		return;

	if (backlog)
		mv_cesa_engine_enqueue_done_locked(engine, backlog,
						   -EINPROGRESS, true);

	ctx = crypto_tfm_ctx(req->tfm);
	ctx->ops->step(req);
}

static int mv_cesa_std_process_locked(struct mv_cesa_engine *engine, u32 status)
{
	struct crypto_async_request *req;
	struct mv_cesa_ctx *ctx;
	int res, cret;

	req = engine->req;
	ctx = crypto_tfm_ctx(req->tfm);
	res = ctx->ops->process(req, status);

	if (res == 0) {
		cret = ctx->ops->complete(req);
		mv_cesa_engine_enqueue_done_locked(engine, req, cret, false);
	} else if (res == -EINPROGRESS) {
		ctx->ops->step(req);
	} else {
		mv_cesa_engine_enqueue_done_locked(engine, req, res, false);
	}

	return res;
}

static void mv_cesa_complete_tasklet(struct tasklet_struct *t)
{
	struct mv_cesa_engine *engine = from_tasklet(engine, t,
						     complete_tasklet);
	unsigned long flags;

	while (true) {
		struct mv_cesa_done_entry entry;
		struct mv_cesa_ctx *ctx;

		spin_lock_irqsave(&engine->lock, flags);
		if (engine->done_tail == engine->done_head) {
			if (unlikely(engine->rearm_deferred && !engine->req)) {
				mv_cesa_rearm_engine_locked(engine);
				if (engine->done_tail != engine->done_head) {
					spin_unlock_irqrestore(&engine->lock,
							       flags);
					continue;
				}
			}
			spin_unlock_irqrestore(&engine->lock, flags);
			break;
		}
		entry = engine->done_ring[engine->done_tail];
		engine->done_tail = (engine->done_tail + 1) &
				    CESA_DONE_RING_MASK;
		spin_unlock_irqrestore(&engine->lock, flags);

		if (unlikely(entry.is_backlog)) {
			crypto_request_complete(entry.req, entry.res);
			continue;
		}

		ctx = crypto_tfm_ctx(entry.req->tfm);
		ctx->ops->cleanup(entry.req);
		crypto_request_complete(entry.req, entry.res);
	}
}

static irqreturn_t mv_cesa_irq(int irq, void *priv)
{
	struct mv_cesa_engine *engine = priv;
	unsigned long flags;
	u32 status, mask;
	bool handled = false;
	bool need_tasklet = false;

	spin_lock_irqsave(&engine->lock, flags);

	while (true) {
		int res;

		mask = mv_cesa_get_int_mask(engine);
		status = readl_relaxed(engine->regs + CESA_SA_INT_STATUS);

		if (!(status & mask))
			break;

		if (!engine->cesa->caps->has_tdma)
			writel_relaxed(~status,
				       engine->regs + CESA_SA_FPGA_INT_STATUS);
		writel(~status, engine->regs + CESA_SA_INT_STATUS);

		handled = true;

		if (likely(engine->chain_hw.first && engine->chain_hw.last))
			res = mv_cesa_tdma_process(engine, status & mask);
		else if (likely(engine->req))
			res = mv_cesa_std_process_locked(engine, status & mask);
		else
			continue;

		if (res != -EINPROGRESS) {
			engine->req = NULL;
			mv_cesa_rearm_engine_locked(engine);
		}
	}

	need_tasklet = (engine->done_head != engine->done_tail);
	spin_unlock_irqrestore(&engine->lock, flags);

	if (likely(need_tasklet))
		tasklet_hi_schedule(&engine->complete_tasklet);

	return handled ? IRQ_HANDLED : IRQ_NONE;
}

int mv_cesa_queue_req(struct crypto_async_request *req,
		      struct mv_cesa_req *creq)
{
	int ret;
	unsigned long flags;
	struct mv_cesa_engine *engine = creq->engine;
	bool has_done = false;

	spin_lock_irqsave(&engine->lock, flags);
	ret = crypto_enqueue_request(&engine->queue, req);
	if ((mv_cesa_req_get_type(creq) == CESA_DMA_REQ) &&
	    (ret == -EINPROGRESS || ret == -EBUSY))
		mv_cesa_tdma_chain(engine, creq);

	if (ret == -EINPROGRESS) {
		mv_cesa_rearm_engine_locked(engine);
		has_done = (engine->done_head != engine->done_tail);
	}
	spin_unlock_irqrestore(&engine->lock, flags);

	if (unlikely(has_done))
		tasklet_hi_schedule(&engine->complete_tasklet);

	return ret;
}

static int mv_cesa_add_algs(struct mv_cesa_dev *cesa)
{
	int ret;
	int i, j;

	for (i = 0; i < cesa->caps->ncipher_algs; i++) {
		ret = crypto_register_skcipher(cesa->caps->cipher_algs[i]);
		if (ret)
			goto err_unregister_crypto;
	}

	for (i = 0; i < cesa->caps->nahash_algs; i++) {
		ret = crypto_register_ahash(cesa->caps->ahash_algs[i]);
		if (ret)
			goto err_unregister_ahash;
	}

	for (i = 0; i < cesa->caps->naead_algs; i++) {
		ret = crypto_register_aead(cesa->caps->aead_algs[i]);
		if (ret)
			goto err_unregister_aead;
	}

	return 0;

err_unregister_aead:
	for (j = 0; j < i; j++)
		crypto_unregister_aead(cesa->caps->aead_algs[j]);
	i = cesa->caps->nahash_algs;

err_unregister_ahash:
	for (j = 0; j < i; j++)
		crypto_unregister_ahash(cesa->caps->ahash_algs[j]);
	i = cesa->caps->ncipher_algs;

err_unregister_crypto:
	for (j = 0; j < i; j++)
		crypto_unregister_skcipher(cesa->caps->cipher_algs[j]);

	return ret;
}

static void mv_cesa_remove_algs(struct mv_cesa_dev *cesa)
{
	int i;

	for (i = 0; i < cesa->caps->naead_algs; i++)
		crypto_unregister_aead(cesa->caps->aead_algs[i]);

	for (i = 0; i < cesa->caps->nahash_algs; i++)
		crypto_unregister_ahash(cesa->caps->ahash_algs[i]);

	for (i = 0; i < cesa->caps->ncipher_algs; i++)
		crypto_unregister_skcipher(cesa->caps->cipher_algs[i]);
}

static struct skcipher_alg *orion_cipher_algs[] = {
	&mv_cesa_ecb_des_alg,
	&mv_cesa_cbc_des_alg,
	&mv_cesa_ecb_des3_ede_alg,
	&mv_cesa_cbc_des3_ede_alg,
	&mv_cesa_ecb_aes_alg,
	&mv_cesa_cbc_aes_alg,
};

static struct ahash_alg *orion_ahash_algs[] = {
	&mv_md5_alg,
	&mv_sha1_alg,
	&mv_ahmac_md5_alg,
	&mv_ahmac_sha1_alg,
};

static struct skcipher_alg *armada_370_cipher_algs[] = {
	&mv_cesa_ecb_des_alg,
	&mv_cesa_cbc_des_alg,
	&mv_cesa_ecb_des3_ede_alg,
	&mv_cesa_cbc_des3_ede_alg,
	&mv_cesa_ecb_aes_alg,
	&mv_cesa_cbc_aes_alg,
};

static struct ahash_alg *armada_370_ahash_algs[] = {
	&mv_md5_alg,
	&mv_sha1_alg,
	&mv_sha256_alg,
	&mv_ahmac_md5_alg,
	&mv_ahmac_sha1_alg,
	&mv_ahmac_sha256_alg,
};

static struct aead_alg *kirkwood_aead_algs[] = {
	&mv_cesa_authenc_hmac_sha1_cbc_aes_alg,
	&mv_cesa_authenc_hmac_sha1_null_alg,
};

static const struct mv_cesa_caps orion_caps = {
	.nengines = 1,
	.cipher_algs = orion_cipher_algs,
	.ncipher_algs = ARRAY_SIZE(orion_cipher_algs),
	.ahash_algs = orion_ahash_algs,
	.nahash_algs = ARRAY_SIZE(orion_ahash_algs),
	.has_tdma = false,
	.has_para_dis = false,
	.has_out_rd_en = false,
};

static const struct mv_cesa_caps kirkwood_caps = {
	.nengines = 1,
	.cipher_algs = orion_cipher_algs,
	.ncipher_algs = ARRAY_SIZE(orion_cipher_algs),
	.ahash_algs = orion_ahash_algs,
	.nahash_algs = ARRAY_SIZE(orion_ahash_algs),
	.aead_algs = kirkwood_aead_algs,
	.naead_algs = ARRAY_SIZE(kirkwood_aead_algs),
	.has_tdma = true,
	.has_para_dis = false,
	.has_out_rd_en = true,
};

static const struct mv_cesa_caps armada_370_caps = {
	.nengines = 1,
	.cipher_algs = armada_370_cipher_algs,
	.ncipher_algs = ARRAY_SIZE(armada_370_cipher_algs),
	.ahash_algs = armada_370_ahash_algs,
	.nahash_algs = ARRAY_SIZE(armada_370_ahash_algs),
	.aead_algs = kirkwood_aead_algs,
	.naead_algs = ARRAY_SIZE(kirkwood_aead_algs),
	.has_tdma = true,
	.has_para_dis = true,
	.has_out_rd_en = false,
};

static const struct mv_cesa_caps armada_xp_caps = {
	.nengines = 2,
	.cipher_algs = armada_370_cipher_algs,
	.ncipher_algs = ARRAY_SIZE(armada_370_cipher_algs),
	.ahash_algs = armada_370_ahash_algs,
	.nahash_algs = ARRAY_SIZE(armada_370_ahash_algs),
	.aead_algs = kirkwood_aead_algs,
	.naead_algs = ARRAY_SIZE(kirkwood_aead_algs),
	.has_tdma = true,
	.has_para_dis = true,
	.has_out_rd_en = false,
};

static const struct of_device_id mv_cesa_of_match_table[] = {
	{ .compatible = "marvell,orion-crypto", .data = &orion_caps },
	{ .compatible = "marvell,kirkwood-crypto", .data = &kirkwood_caps },
	{ .compatible = "marvell,dove-crypto", .data = &kirkwood_caps },
	{ .compatible = "marvell,armada-370-crypto", .data = &armada_370_caps },
	{ .compatible = "marvell,armada-xp-crypto", .data = &armada_xp_caps },
	{ .compatible = "marvell,armada-375-crypto", .data = &armada_xp_caps },
	{ .compatible = "marvell,armada-38x-crypto", .data = &armada_xp_caps },
	{}
};
MODULE_DEVICE_TABLE(of, mv_cesa_of_match_table);

static void
mv_cesa_conf_mbus_windows(struct mv_cesa_engine *engine,
			  const struct mbus_dram_target_info *dram)
{
	void __iomem *iobase = engine->regs;
	int i;

	for (i = 0; i < 4; i++) {
		writel(0, iobase + CESA_TDMA_WINDOW_CTRL(i));
		writel(0, iobase + CESA_TDMA_WINDOW_BASE(i));
	}

	for (i = 0; i < dram->num_cs; i++) {
		const struct mbus_dram_window *cs = dram->cs + i;

		writel(((cs->size - 1) & 0xffff0000) |
		       (cs->mbus_attr << 8) |
		       (dram->mbus_dram_target_id << 4) | 1,
		       iobase + CESA_TDMA_WINDOW_CTRL(i));
		writel(cs->base, iobase + CESA_TDMA_WINDOW_BASE(i));
	}
}

static void mv_cesa_release_cached_pools(void *data)
{
	struct mv_cesa_dev *cesa = data;
	struct mv_cesa_dev_dma *dma = cesa->dma;

	if (!dma)
		return;

	if (dma->fast_slot_base) {
		dma_unmap_single(cesa->dev, dma->fast_slot_dma,
				 CESA_FAST_SLOT_COUNT *
				 sizeof(struct mv_cesa_fast_slot),
				 DMA_BIDIRECTIONAL);
		kfree(dma->fast_slot_base);
		dma->fast_slot_base = NULL;
	}

	if (dma->op_pool_base) {
		dma_unmap_single(cesa->dev, dma->op_pool_dma,
				 CESA_OP_CACHED_POOL_COUNT *
				 sizeof(struct mv_cesa_op_ctx),
				 DMA_BIDIRECTIONAL);
		kfree(dma->op_pool_base);
		dma->op_pool_base = NULL;
	}

	if (dma->tdma_pool_base) {
		dma_unmap_single(cesa->dev, dma->tdma_pool_dma,
				 CESA_TDMA_CACHED_POOL_COUNT *
				 sizeof(struct mv_cesa_tdma_desc),
				 DMA_TO_DEVICE);
		kfree(dma->tdma_pool_base);
		dma->tdma_pool_base = NULL;
	}
}

static int mv_cesa_dev_dma_init(struct mv_cesa_dev *cesa)
{
	struct device *dev = cesa->dev;
	struct mv_cesa_dev_dma *dma;
	size_t tdma_sz, op_sz;
	int i, ret;

	if (!cesa->caps->has_tdma)
		return 0;

	dma = devm_kzalloc_obj(dev, *dma);
	if (!dma)
		return -ENOMEM;

	spin_lock_init(&dma->pool_lock);

	dma->tdma_desc_pool = dmam_pool_create("tdma_desc", dev,
					sizeof(struct mv_cesa_tdma_desc),
					16, 0);
	if (!dma->tdma_desc_pool)
		return -ENOMEM;

	dma->op_pool = dmam_pool_create("cesa_op", dev,
					sizeof(struct mv_cesa_op_ctx), 16, 0);
	if (!dma->op_pool)
		return -ENOMEM;

	dma->cache_pool = dmam_pool_create("cesa_cache", dev,
					   CESA_MAX_HASH_BLOCK_SIZE, 1, 0);
	if (!dma->cache_pool)
		return -ENOMEM;

	dma->padding_pool = dmam_pool_create("cesa_padding", dev, 72, 1, 0);
	if (!dma->padding_pool)
		return -ENOMEM;

	cesa->dma = dma;

	/* Pre-allocate cached descriptor and op pools (32B & 128B aligned) */
	tdma_sz = CESA_TDMA_CACHED_POOL_COUNT * sizeof(struct mv_cesa_tdma_desc);
	op_sz = CESA_OP_CACHED_POOL_COUNT * sizeof(struct mv_cesa_op_ctx);

	dma->tdma_pool_base = kmalloc(tdma_sz, GFP_KERNEL);
	if (dma->tdma_pool_base) {
		dma->tdma_pool_dma = dma_map_single(dev, dma->tdma_pool_base,
						    tdma_sz, DMA_TO_DEVICE);
		if (dma_mapping_error(dev, dma->tdma_pool_dma)) {
			kfree(dma->tdma_pool_base);
			dma->tdma_pool_base = NULL;
		} else {
			for (i = 0; i < CESA_TDMA_CACHED_POOL_COUNT - 1; i++)
				dma->tdma_pool_base[i].next =
					&dma->tdma_pool_base[i + 1];
			dma->tdma_pool_base[CESA_TDMA_CACHED_POOL_COUNT - 1].next = NULL;
			dma->tdma_free_head = &dma->tdma_pool_base[0];
		}
	}

	dma->op_pool_base = kmalloc(op_sz, GFP_KERNEL);
	if (dma->op_pool_base) {
		dma->op_pool_dma = dma_map_single(dev, dma->op_pool_base,
						  op_sz, DMA_BIDIRECTIONAL);
		if (dma_mapping_error(dev, dma->op_pool_dma)) {
			kfree(dma->op_pool_base);
			dma->op_pool_base = NULL;
		} else {
			for (i = 0; i < CESA_OP_CACHED_POOL_COUNT - 1; i++)
				*(void **)&dma->op_pool_base[i] =
					&dma->op_pool_base[i + 1];
			*(void **)&dma->op_pool_base[CESA_OP_CACHED_POOL_COUNT - 1] = NULL;
			dma->op_free_head = &dma->op_pool_base[0];
		}
	}

	dma->fast_slot_base = kmalloc(CESA_FAST_SLOT_COUNT *
				      sizeof(struct mv_cesa_fast_slot),
				      GFP_KERNEL);
	if (dma->fast_slot_base) {
		size_t slot_sz = CESA_FAST_SLOT_COUNT *
				 sizeof(struct mv_cesa_fast_slot);

		dma->fast_slot_dma = dma_map_single(dev, dma->fast_slot_base,
						    slot_sz, DMA_BIDIRECTIONAL);
		if (dma_mapping_error(dev, dma->fast_slot_dma)) {
			kfree(dma->fast_slot_base);
			dma->fast_slot_base = NULL;
		} else {
			for (i = 0; i < CESA_FAST_SLOT_COUNT - 1; i++)
				*(void **)&dma->fast_slot_base[i] =
					&dma->fast_slot_base[i + 1];
			*(void **)&dma->fast_slot_base[CESA_FAST_SLOT_COUNT - 1] = NULL;
			dma->fast_slot_free_head = &dma->fast_slot_base[0];
		}
	}

	ret = devm_add_action_or_reset(dev, mv_cesa_release_cached_pools, cesa);
	if (ret)
		return ret;

	return 0;
}

static void mv_cesa_release_sram(void *data);

static int mv_cesa_get_sram(struct platform_device *pdev, int idx)
{
	struct mv_cesa_dev *cesa = platform_get_drvdata(pdev);
	struct mv_cesa_engine *engine = &cesa->engines[idx];
	struct resource *res;

	engine->pool = of_gen_pool_get(cesa->dev->of_node,
				       "marvell,crypto-srams", idx);
	if (engine->pool) {
		engine->sram_pool = gen_pool_dma_alloc(engine->pool,
						       cesa->sram_size,
						       &engine->sram_dma);
		if (!engine->sram_pool) {
			engine->pool = NULL;
			return -ENOMEM;
		}

		return devm_add_action_or_reset(cesa->dev, mv_cesa_release_sram,
					engine);
	}

	engine->sram = devm_platform_get_and_ioremap_resource(pdev, idx, &res);
	if (IS_ERR(engine->sram))
		return PTR_ERR(engine->sram);

	engine->sram_dma = dma_map_resource(cesa->dev, res->start,
					    cesa->sram_size,
					    DMA_BIDIRECTIONAL, 0);
	if (dma_mapping_error(cesa->dev, engine->sram_dma))
		return -ENOMEM;

	return devm_add_action_or_reset(cesa->dev, mv_cesa_release_sram, engine);
}

static void mv_cesa_release_sram(void *data)
{
	struct mv_cesa_engine *engine = data;
	struct mv_cesa_dev *cesa = engine->cesa;

	if (engine->pool)
		gen_pool_free(engine->pool, (unsigned long)engine->sram_pool,
			      cesa->sram_size);
	else
		dma_unmap_resource(cesa->dev, engine->sram_dma,
				   cesa->sram_size, DMA_BIDIRECTIONAL, 0);
}

static int mv_cesa_probe(struct platform_device *pdev)
{
	const struct mv_cesa_caps *caps = &orion_caps;
	const struct mbus_dram_target_info *dram;
	struct device *dev = &pdev->dev;
	struct mv_cesa_dev *cesa;
	struct mv_cesa_engine *engine;
	int irq, ret, i, cpu;
	u32 sram_size;

	if (cesa_dev) {
		dev_err(&pdev->dev, "Only one CESA device authorized\n");
		return -EEXIST;
	}

	if (dev->of_node) {
		caps = of_device_get_match_data(dev);
		if (!caps)
			return -ENOTSUPP;
	}

	cesa = devm_kzalloc_flex(dev, *cesa, engines, caps->nengines);
	if (!cesa)
		return -ENOMEM;

	cesa->caps = caps;
	cesa->dev = dev;

	sram_size = CESA_SA_DEFAULT_SRAM_SIZE;
	of_property_read_u32(cesa->dev->of_node, "marvell,crypto-sram-size",
			     &sram_size);

	cesa->sram_size = max(sram_size, CESA_SA_MIN_SRAM_SIZE);

	spin_lock_init(&cesa->lock);

	cesa->regs = devm_platform_ioremap_resource_byname(pdev, "regs");
	if (IS_ERR(cesa->regs))
		return PTR_ERR(cesa->regs);

	ret = mv_cesa_dev_dma_init(cesa);
	if (ret)
		return ret;

	dram = mv_mbus_dram_info_nooverlap();

	platform_set_drvdata(pdev, cesa);

	for (i = 0; i < caps->nengines; i++) {
		engine = &cesa->engines[i];
		char res_name[16];

		engine->id = i;
		engine->cesa = cesa;
		spin_lock_init(&engine->lock);

		ret = mv_cesa_get_sram(pdev, i);
		if (ret)
			return ret;

		irq = platform_get_irq(pdev, i);
		if (irq < 0)
			return irq;

		engine->irq = irq;

		/*
		 * Not all platforms can gate the CESA clocks: do not complain
		 * if the clock does not exist.
		 */
		snprintf(res_name, sizeof(res_name), "cesa%u", i);
		engine->clk = devm_clk_get_optional_enabled(dev, res_name);
		if (IS_ERR(engine->clk)) {
			engine->clk = devm_clk_get_optional_enabled(dev, NULL);
			if (IS_ERR(engine->clk))
				return PTR_ERR(engine->clk);
		}

		snprintf(res_name, sizeof(res_name), "cesaz%u", i);
		engine->zclk = devm_clk_get_optional_enabled(dev, res_name);
		if (IS_ERR(engine->zclk))
			return PTR_ERR(engine->zclk);

		engine->regs = cesa->regs + CESA_ENGINE_OFF(i);

		if (dram && cesa->caps->has_tdma)
			mv_cesa_conf_mbus_windows(engine, dram);

		writel(0, engine->regs + CESA_SA_INT_STATUS);
		writel(CESA_SA_CFG_STOP_DIG_ERR,
		       engine->regs + CESA_SA_CFG);
		writel(engine->sram_dma & CESA_SA_SRAM_MSK,
		       engine->regs + CESA_SA_DESC_P0);

		tasklet_setup(&engine->complete_tasklet,
			      mv_cesa_complete_tasklet);

		ret = devm_request_irq(dev, irq, mv_cesa_irq, 0,
				       dev_name(&pdev->dev), engine);
		if (ret)
			return ret;

		/* Set affinity */
		cpu = cpumask_local_spread(engine->id, NUMA_NO_NODE);
		irq_set_affinity_hint(irq, get_cpu_mask(cpu));

		crypto_init_queue(&engine->queue, CESA_CRYPTO_DEFAULT_MAX_QLEN);
		atomic_set(&engine->load, 0);
		engine->chain_sw_reqs = 0;
		engine->done_head = 0;
		engine->done_tail = 0;
		engine->rearm_deferred = false;
		engine->tdma_configured = false;
	}

	cesa_dev = cesa;

	ret = mv_cesa_add_algs(cesa);
	if (ret) {
		cesa_dev = NULL;
		return ret;
	}

	dev_info(dev, "CESA device successfully registered\n");

	return 0;
}

static void mv_cesa_remove(struct platform_device *pdev)
{
	struct mv_cesa_dev *cesa = platform_get_drvdata(pdev);
	int i;

	mv_cesa_remove_algs(cesa);

	for (i = 0; i < cesa->caps->nengines; i++) {
		struct mv_cesa_engine *engine = &cesa->engines[i];

		writel(0, engine->regs + CESA_SA_INT_MSK);
		irq_set_affinity_hint(engine->irq, NULL);
		devm_free_irq(&pdev->dev, engine->irq, engine);
		tasklet_kill(&engine->complete_tasklet);
	}

	cesa_dev = NULL;
}

static const struct platform_device_id mv_cesa_plat_id_table[] = {
	{ .name = "mv_crypto" },
	{ /* sentinel */ },
};
MODULE_DEVICE_TABLE(platform, mv_cesa_plat_id_table);

static struct platform_driver marvell_cesa = {
	.probe		= mv_cesa_probe,
	.remove		= mv_cesa_remove,
	.id_table	= mv_cesa_plat_id_table,
	.driver		= {
		.name	= "marvell-cesa",
		.of_match_table = mv_cesa_of_match_table,
	},
};
module_platform_driver(marvell_cesa);

MODULE_AUTHOR("Boris Brezillon <boris.brezillon@free-electrons.com>");
MODULE_AUTHOR("Arnaud Ebalard <arno@natisbad.org>");
MODULE_DESCRIPTION("Support for Marvell's cryptographic engine");
MODULE_LICENSE("GPL v2");
