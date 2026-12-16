// SPDX-License-Identifier: GPL-2.0-only
/*
 * Provide TDMA helper functions used by cipher and hash algorithm
 * implementations.
 *
 * Author: Boris Brezillon <boris.brezillon@free-electrons.com>
 * Author: Arnaud Ebalard <arno@natisbad.org>
 *
 * This work is based on an initial version written by
 * Sebastian Andrzej Siewior < sebastian at breakpoint dot cc >
 */

#include <linux/dma-mapping.h>

#include "cesa.h"

bool mv_cesa_req_dma_iter_next_transfer(struct mv_cesa_dma_iter *iter,
					struct mv_cesa_sg_dma_iter *sgiter,
					unsigned int len)
{
	if (!sgiter->sg)
		return false;

	sgiter->op_offset += len;
	sgiter->offset += len;
	if (sgiter->offset == sg_dma_len(sgiter->sg)) {
		if (sg_is_last(sgiter->sg))
			return false;
		sgiter->offset = 0;
		sgiter->sg = sg_next(sgiter->sg);
	}

	if (sgiter->op_offset == iter->op_len)
		return false;

	return true;
}

static struct mv_cesa_tdma_desc *mv_cesa_tdma_alloc(gfp_t flags)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	struct mv_cesa_tdma_desc *tdma = NULL;
	unsigned long irqflags;
	dma_addr_t dma_handle;

	if (likely(dma->tdma_pool_base)) {
		spin_lock_irqsave(&dma->pool_lock, irqflags);
		tdma = dma->tdma_free_head;
		if (likely(tdma))
			dma->tdma_free_head = tdma->next;
		spin_unlock_irqrestore(&dma->pool_lock, irqflags);

		if (likely(tdma)) {
			dma_handle = dma->tdma_pool_dma +
				     ((void *)tdma - (void *)dma->tdma_pool_base);
			tdma->byte_cnt = 0;
			tdma->src = 0;
			tdma->dst = 0;
			tdma->next_dma = 0;
			tdma->cur_dma = dma_handle;
			tdma->next = NULL;
			tdma->op = NULL;
			tdma->flags = 0;
			return tdma;
		}
	}

	tdma = dma_pool_zalloc(dma->tdma_desc_pool, flags, &dma_handle);
	if (!tdma)
		return NULL;
	tdma->cur_dma = dma_handle;
	return tdma;
}

static void mv_cesa_tdma_free_chain(struct mv_cesa_tdma_desc *first)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	struct mv_cesa_tdma_desc *tdma = first;
	struct mv_cesa_tdma_desc *cached_head = NULL, *cached_tail = NULL;
	void *op_head = NULL, *op_tail = NULL;
	unsigned long irqflags;

	while (tdma) {
		struct mv_cesa_tdma_desc *old_tdma = tdma;
		u32 type = old_tdma->flags & CESA_TDMA_TYPE_MSK;

		tdma = old_tdma->next;

		if (type == CESA_TDMA_OP) {
			struct mv_cesa_op_ctx *op = old_tdma->op;

			if (likely(mv_cesa_op_is_from_pool(dma, op))) {
				*(void **)op = op_head;
				if (!op_tail)
					op_tail = op;
				op_head = op;
			} else {
				dma_pool_free(dma->op_pool, op,
					      le32_to_cpu(old_tdma->src));
			}
		}

		if (likely(mv_cesa_tdma_is_from_pool(dma, old_tdma))) {
			old_tdma->next = cached_head;
			if (!cached_tail)
				cached_tail = old_tdma;
			cached_head = old_tdma;
		} else {
			dma_pool_free(dma->tdma_desc_pool, old_tdma,
				      old_tdma->cur_dma);
		}
	}

	if (likely(cached_head || op_head)) {
		spin_lock_irqsave(&dma->pool_lock, irqflags);
		if (cached_head) {
			cached_tail->next = dma->tdma_free_head;
			dma->tdma_free_head = cached_head;
		}
		if (op_head) {
			*(void **)op_tail = dma->op_free_head;
			dma->op_free_head = op_head;
		}
		spin_unlock_irqrestore(&dma->pool_lock, irqflags);
	}
}

static struct mv_cesa_op_ctx *mv_cesa_op_alloc(gfp_t flags,
					       dma_addr_t *dma_handle)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	struct mv_cesa_op_ctx *op = NULL;
	unsigned long irqflags;

	if (likely(dma->op_pool_base)) {
		spin_lock_irqsave(&dma->pool_lock, irqflags);
		op = dma->op_free_head;
		if (likely(op))
			dma->op_free_head = *(void **)op;
		spin_unlock_irqrestore(&dma->pool_lock, irqflags);

		if (likely(op)) {
			*dma_handle = dma->op_pool_dma +
				      ((void *)op - (void *)dma->op_pool_base);
			return op;
		}
	}

	return dma_pool_alloc(dma->op_pool, flags, dma_handle);
}

void mv_cesa_dma_step(struct mv_cesa_req *dreq)
{
	struct mv_cesa_engine *engine = dreq->engine;

	if (engine->chain_sw.first == dreq->chain.first) {
		engine->chain_sw.first = NULL;
		engine->chain_sw.last = NULL;
		engine->chain_sw_reqs = 0;
	}
	engine->chain_hw.first = dreq->chain.first;
	engine->chain_hw.last = dreq->chain.last;

	if (unlikely(!engine->tdma_configured)) {
		u32 sa_cfg = CESA_SA_CFG_ACT_CH0_IDMA | CESA_SA_CFG_MULTI_PKT |
			     CESA_SA_CFG_CH0_W_IDMA;
		u32 tdma_ctrl = CESA_TDMA_DST_BURST_128B |
				CESA_TDMA_SRC_BURST_128B |
				CESA_TDMA_NO_BYTE_SWAP | CESA_TDMA_EN;

		if (engine->cesa->caps->has_para_dis)
			sa_cfg |= CESA_SA_CFG_PARA_DIS;
		if (engine->cesa->caps->has_out_rd_en)
			tdma_ctrl |= CESA_TDMA_OUT_RD_EN;

		writel_relaxed(0, engine->regs + CESA_SA_CFG);
		mv_cesa_set_int_mask(engine, CESA_SA_INT_ACC0_IDMA_DONE);
		writel_relaxed(tdma_ctrl, engine->regs + CESA_TDMA_CONTROL);
		writel_relaxed(sa_cfg, engine->regs + CESA_SA_CFG);
		engine->tdma_configured = true;
	}

	writel_relaxed(dreq->chain.first->cur_dma,
		       engine->regs + CESA_TDMA_NEXT_ADDR);
	writel(CESA_SA_CMD_EN_CESA_SA_ACCL0, engine->regs + CESA_SA_CMD);
}

struct mv_cesa_fast_slot *mv_cesa_fast_slot_alloc(dma_addr_t *dma_handle)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	struct mv_cesa_fast_slot *slot;
	unsigned long irqflags;

	if (unlikely(!dma->fast_slot_base))
		return NULL;

	spin_lock_irqsave(&dma->pool_lock, irqflags);
	slot = dma->fast_slot_free_head;
	if (likely(slot))
		dma->fast_slot_free_head = *(void **)slot;
	spin_unlock_irqrestore(&dma->pool_lock, irqflags);

	if (likely(slot))
		*dma_handle = dma->fast_slot_dma +
			      ((void *)slot - (void *)dma->fast_slot_base);
	return slot;
}

void mv_cesa_fast_slot_free(struct mv_cesa_fast_slot *slot)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	unsigned long irqflags;

	spin_lock_irqsave(&dma->pool_lock, irqflags);
	*(void **)slot = dma->fast_slot_free_head;
	dma->fast_slot_free_head = slot;
	spin_unlock_irqrestore(&dma->pool_lock, irqflags);
}

void mv_cesa_dma_cleanup(struct mv_cesa_req *dreq)
{
	if (dreq->chain.first) {
		if (likely(dreq->chain.first->flags & CESA_TDMA_FAST_SLOT)) {
			struct mv_cesa_fast_slot *slot =
				container_of(dreq->chain.first,
					     struct mv_cesa_fast_slot,
					     descs[0]);
			mv_cesa_fast_slot_free(slot);
		} else {
			mv_cesa_tdma_free_chain(dreq->chain.first);
		}
	}

	dreq->chain.first = NULL;
	dreq->chain.last = NULL;
}

void mv_cesa_dma_prepare(struct mv_cesa_req *dreq,
			 struct mv_cesa_engine *engine)
{
	struct mv_cesa_dev_dma *dma = cesa_dev->dma;
	struct device *dev = cesa_dev->dev;
	struct mv_cesa_tdma_desc *tdma;

	if (likely(dreq->chain.first &&
		   (dreq->chain.first->flags & CESA_TDMA_FAST_SLOT))) {
		struct mv_cesa_fast_slot *slot =
			container_of(dreq->chain.first,
				     struct mv_cesa_fast_slot, descs[0]);
		dma_addr_t slot_dma = dma->fast_slot_dma +
				      ((void *)slot -
				       (void *)dma->fast_slot_base);
		unsigned int ndescs = 0;

		for (tdma = dreq->chain.first; tdma; tdma = tdma->next) {
			if (tdma->flags & CESA_TDMA_DST_IN_SRAM)
				tdma->dst = cpu_to_le32(tdma->dst_dma +
							engine->sram_dma);
			if (tdma->flags & CESA_TDMA_SRC_IN_SRAM)
				tdma->src = cpu_to_le32(tdma->src_dma +
							engine->sram_dma);
			if ((tdma->flags & CESA_TDMA_TYPE_MSK) == CESA_TDMA_OP) {
				if (tdma->flags & CESA_TDMA_OP_RAW)
					mv_cesa_adjust_aead_op(engine, tdma->op);
				else
					mv_cesa_adjust_op(engine, tdma->op);
			}
			ndescs++;
		}

		/*
		 * Single contiguous cache flush for op_ctx + all descriptors
		 * in this fast slot (1 L1 flush + 1 L2 clean + 1 drain WB).
		 */
		dma_sync_single_for_device(dev, slot_dma,
					   sizeof(slot->op) +
					   ndescs * sizeof(slot->descs[0]),
					   DMA_BIDIRECTIONAL);
		return;
	}

	for (tdma = dreq->chain.first; tdma; tdma = tdma->next) {
		if (tdma->flags & CESA_TDMA_DST_IN_SRAM)
			tdma->dst = cpu_to_le32(tdma->dst_dma + engine->sram_dma);

		if (tdma->flags & CESA_TDMA_SRC_IN_SRAM)
			tdma->src = cpu_to_le32(tdma->src_dma + engine->sram_dma);

		if ((tdma->flags & CESA_TDMA_TYPE_MSK) == CESA_TDMA_OP) {
			if (tdma->flags & CESA_TDMA_OP_RAW)
				mv_cesa_adjust_aead_op(engine, tdma->op);
			else
				mv_cesa_adjust_op(engine, tdma->op);

			if (likely(mv_cesa_op_is_cached(dma, tdma->op)))
				dma_sync_single_for_device(dev,
					le32_to_cpu(tdma->src),
					le32_to_cpu(tdma->byte_cnt) & ~BIT(31),
					DMA_BIDIRECTIONAL);
		}

		if (likely(mv_cesa_tdma_is_cached(dma, tdma)))
			dma_sync_single_for_device(dev, tdma->cur_dma,
						   16, DMA_TO_DEVICE);
	}
}

void mv_cesa_tdma_chain(struct mv_cesa_engine *engine,
			struct mv_cesa_req *dreq)
{
	struct mv_cesa_tdma_desc *last = engine->chain_sw.last;

	/*
	 * Break the DMA chain if the request being queued needs the IV
	 * regs to be set before launching the request, or if the chain
	 * reached CESA_MAX_CHAIN_REQS (bounding done_ring consumption).
	 */
	if (!last || engine->chain_sw_reqs >= CESA_MAX_CHAIN_REQS ||
	    (dreq->chain.first->flags & CESA_TDMA_SET_STATE)) {
		engine->chain_sw.first = dreq->chain.first;
		engine->chain_sw_reqs = 1;
	} else {
		last->next = dreq->chain.first;
		last->next_dma = cpu_to_le32(dreq->chain.first->cur_dma);
		if (likely(mv_cesa_tdma_is_cached(cesa_dev->dma, last)))
			dma_sync_single_for_device(cesa_dev->dev, last->cur_dma,
						   16, DMA_TO_DEVICE);
		engine->chain_sw_reqs++;
	}
	last = dreq->chain.last;
	engine->chain_sw.last = last;
	/*
	 * Break the DMA chain if the CESA_TDMA_BREAK_CHAIN is set on
	 * the last element of the current chain.
	 */
	if (last->flags & CESA_TDMA_BREAK_CHAIN) {
		engine->chain_sw.first = NULL;
		engine->chain_sw.last = NULL;
		engine->chain_sw_reqs = 0;
	}
}

int mv_cesa_tdma_process(struct mv_cesa_engine *engine, u32 status)
{
	struct crypto_async_request *req = NULL;
	struct mv_cesa_tdma_desc *tdma = NULL, *next = NULL;
	dma_addr_t tdma_cur;
	int res = 0;

	tdma_cur = readl_relaxed(engine->regs + CESA_TDMA_CUR);

	for (tdma = engine->chain_hw.first; tdma; tdma = next) {
		next = tdma->next;

		if (tdma->flags & CESA_TDMA_END_OF_REQ) {
			struct crypto_async_request *backlog = NULL;
			struct mv_cesa_ctx *ctx;
			u32 current_status;
			int cret;

			if (!req)
				req = engine->req;
			else
				req = mv_cesa_dequeue_req_locked(engine,
								 &backlog);

			engine->chain_hw.first = tdma->next;
			tdma->next = NULL;

			if (engine->chain_hw.first == NULL)
				engine->chain_hw.last = NULL;

			ctx = crypto_tfm_ctx(req->tfm);
			current_status = (tdma->cur_dma == tdma_cur) ?
					  status : CESA_SA_INT_ACC0_IDMA_DONE;
			res = ctx->ops->process(req, current_status);
			if (unlikely(res == -EINPROGRESS))
				break;

			cret = ctx->ops->complete(req);
			if (!res)
				res = cret;

			mv_cesa_engine_enqueue_done_locked(engine, req, res,
							   false);

			if (backlog)
				mv_cesa_engine_enqueue_done_locked(engine,
								   backlog,
								   -EINPROGRESS,
								   true);

			/*
			 * Auth failure (-EBADMSG) is per-packet and does not
			 * halt the TDMA chain; keep draining remaining packets.
			 */
			if (res == -EBADMSG)
				res = 0;
		}

		if (res || tdma->cur_dma == tdma_cur)
			break;
	}

	return res;
}

static struct mv_cesa_tdma_desc *
mv_cesa_dma_add_desc(struct mv_cesa_tdma_chain *chain, gfp_t flags)
{
	struct mv_cesa_tdma_desc *new_tdma;

	new_tdma = mv_cesa_tdma_alloc(flags);
	if (!new_tdma)
		return ERR_PTR(-ENOMEM);

	if (chain->last) {
		chain->last->next_dma = cpu_to_le32(new_tdma->cur_dma);
		chain->last->next = new_tdma;
	} else {
		chain->first = new_tdma;
	}

	chain->last = new_tdma;

	return new_tdma;
}

int mv_cesa_dma_add_result_op(struct mv_cesa_tdma_chain *chain, dma_addr_t src,
			  u32 size, u32 flags, gfp_t gfp_flags)
{
	struct mv_cesa_tdma_desc *tdma, *op_desc;

	tdma = mv_cesa_dma_add_desc(chain, gfp_flags);
	if (IS_ERR(tdma))
		return PTR_ERR(tdma);

	/* We re-use an existing op_desc object to retrieve the context
	 * and result instead of allocating a new one.
	 * There is at least one object of this type in a CESA crypto
	 * req, just pick the first one in the chain.
	 */
	for (op_desc = chain->first; op_desc; op_desc = op_desc->next) {
		u32 type = op_desc->flags & CESA_TDMA_TYPE_MSK;

		if (type == CESA_TDMA_OP)
			break;
	}

	if (!op_desc)
		return -EIO;

	tdma->byte_cnt = cpu_to_le32(size | BIT(31));
	tdma->src_dma = src;
	tdma->dst_dma = op_desc->src_dma;
	tdma->op = op_desc->op;

	flags &= (CESA_TDMA_DST_IN_SRAM | CESA_TDMA_SRC_IN_SRAM);
	tdma->flags = flags | CESA_TDMA_RESULT;
	return 0;
}

struct mv_cesa_op_ctx *mv_cesa_dma_add_op_sz(struct mv_cesa_tdma_chain *chain,
					     const struct mv_cesa_op_ctx *op_templ,
					     unsigned int size,
					     u32 extra_flags,
					     gfp_t flags)
{
	struct mv_cesa_tdma_desc *tdma;
	struct mv_cesa_op_ctx *op;
	dma_addr_t dma_handle;

	tdma = mv_cesa_dma_add_desc(chain, flags);
	if (IS_ERR(tdma))
		return ERR_CAST(tdma);

	op = mv_cesa_op_alloc(flags, &dma_handle);
	if (!op)
		return ERR_PTR(-ENOMEM);

	memcpy(op, op_templ, size);

	tdma = chain->last;
	tdma->op = op;
	tdma->byte_cnt = cpu_to_le32(size | BIT(31));
	tdma->src = cpu_to_le32(dma_handle);
	tdma->dst_dma = CESA_SA_CFG_SRAM_OFFSET;
	tdma->flags = CESA_TDMA_DST_IN_SRAM | CESA_TDMA_OP | extra_flags;

	return op;
}

struct mv_cesa_op_ctx *mv_cesa_dma_add_op(struct mv_cesa_tdma_chain *chain,
					const struct mv_cesa_op_ctx *op_templ,
					bool skip_ctx,
					gfp_t flags)
{
	unsigned int size = skip_ctx ? sizeof(op_templ->desc) : sizeof(*op_templ);

	return mv_cesa_dma_add_op_sz(chain, op_templ, size, 0, flags);
}

int mv_cesa_dma_add_data_transfer(struct mv_cesa_tdma_chain *chain,
				  dma_addr_t dst, dma_addr_t src, u32 size,
				  u32 flags, gfp_t gfp_flags)
{
	struct mv_cesa_tdma_desc *tdma;

	tdma = mv_cesa_dma_add_desc(chain, gfp_flags);
	if (IS_ERR(tdma))
		return PTR_ERR(tdma);

	tdma->byte_cnt = cpu_to_le32(size | BIT(31));
	tdma->src_dma = src;
	tdma->dst_dma = dst;

	flags &= (CESA_TDMA_DST_IN_SRAM | CESA_TDMA_SRC_IN_SRAM);
	tdma->flags = flags | CESA_TDMA_DATA;

	return 0;
}

int mv_cesa_dma_add_dummy_launch(struct mv_cesa_tdma_chain *chain, gfp_t flags)
{
	struct mv_cesa_tdma_desc *tdma;

	tdma = mv_cesa_dma_add_desc(chain, flags);
	return PTR_ERR_OR_ZERO(tdma);
}

int mv_cesa_dma_add_dummy_end(struct mv_cesa_tdma_chain *chain, gfp_t flags)
{
	struct mv_cesa_tdma_desc *tdma;

	tdma = mv_cesa_dma_add_desc(chain, flags);
	if (IS_ERR(tdma))
		return PTR_ERR(tdma);

	tdma->byte_cnt = cpu_to_le32(BIT(31));

	return 0;
}

int mv_cesa_dma_add_op_transfers(struct mv_cesa_tdma_chain *chain,
				 struct mv_cesa_dma_iter *dma_iter,
				 struct mv_cesa_sg_dma_iter *sgiter,
				 gfp_t gfp_flags)
{
	u32 flags = sgiter->dir == DMA_TO_DEVICE ?
		    CESA_TDMA_DST_IN_SRAM : CESA_TDMA_SRC_IN_SRAM;
	unsigned int len;

	do {
		dma_addr_t dst, src;
		int ret;

		len = mv_cesa_req_dma_iter_transfer_len(dma_iter, sgiter);
		if (sgiter->dir == DMA_TO_DEVICE) {
			dst = CESA_SA_DATA_SRAM_OFFSET + sgiter->op_offset;
			src = sg_dma_address(sgiter->sg) + sgiter->offset;
		} else {
			dst = sg_dma_address(sgiter->sg) + sgiter->offset;
			src = CESA_SA_DATA_SRAM_OFFSET + sgiter->op_offset;
		}

		ret = mv_cesa_dma_add_data_transfer(chain, dst, src, len,
						    flags, gfp_flags);
		if (ret)
			return ret;

	} while (mv_cesa_req_dma_iter_next_transfer(dma_iter, sgiter, len));

	return 0;
}

size_t mv_cesa_sg_copy(struct mv_cesa_engine *engine,
		       struct scatterlist *sgl, unsigned int nents,
		       unsigned int sram_off, size_t buflen, off_t skip,
		       bool to_sram)
{
	unsigned int sg_flags = SG_MITER_ATOMIC;
	struct sg_mapping_iter miter;
	unsigned int offset = 0;

	if (to_sram)
		sg_flags |= SG_MITER_FROM_SG;
	else
		sg_flags |= SG_MITER_TO_SG;

	sg_miter_start(&miter, sgl, nents, sg_flags);

	if (!sg_miter_skip(&miter, skip))
		return 0;

	while ((offset < buflen) && sg_miter_next(&miter)) {
		unsigned int len;

		len = min(miter.length, buflen - offset);

		if (to_sram) {
			if (engine->pool)
				memcpy(engine->sram_pool + sram_off + offset,
				       miter.addr, len);
			else
				memcpy_toio(engine->sram + sram_off + offset,
					    miter.addr, len);
		} else {
			if (engine->pool)
				memcpy(miter.addr,
				       engine->sram_pool + sram_off + offset,
				       len);
			else
				memcpy_fromio(miter.addr,
					      engine->sram + sram_off + offset,
					      len);
		}

		offset += len;
	}

	sg_miter_stop(&miter);

	return offset;
}
