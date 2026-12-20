// SPDX-License-Identifier: GPL-2.0-only
/*
 * Combined single-pass AEAD (authenc) support for Marvell CESA.
 * Uses hardware CRYPTO_THEN_MAC (encrypt) and MAC_THEN_CRYPTO (decrypt)
 * in a single SRAM/TDMA pass.
 */

#include <crypto/aes.h>
#include <crypto/algapi.h>
#include <crypto/authenc.h>
#include <crypto/hmac.h>
#include <crypto/internal/aead.h>
#include <crypto/internal/hash.h>
#include <crypto/scatterwalk.h>
#include <crypto/sha1.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/scatterlist.h>

#include "cesa.h"

struct mv_cesa_aead_ctx {
	struct mv_cesa_ctx base;
	struct mv_cesa_op_ctx enc_tmpl;
	struct mv_cesa_op_ctx dec_tmpl;
	u32 enc_base_cfg;
	u32 dec_base_cfg;
	struct crypto_aead *fallback;
};

struct mv_cesa_aead_req {
	struct mv_cesa_req base;
	int src_nents;
	int dst_nents;
	enum dma_data_direction src_dma_dir;
	unsigned int total_len;
	u8 orig_icv[SHA1_DIGEST_SIZE];
	bool is_decrypt;
	bool icv_to_dst;
	bool icv_ready;
	struct aead_request fallback_req;
};

static int mv_cesa_aead_add_sg_xfer(struct mv_cesa_tdma_chain *chain,
				    struct scatterlist *sgl,
				    unsigned int sg_off,
				    unsigned int sram_off,
				    unsigned int len,
				    bool to_sram,
				    gfp_t gfp_flags)
{
	struct scatterlist *sg = sgl;
	unsigned int off = sg_off;
	u32 xfer_flags = to_sram ? CESA_TDMA_DST_IN_SRAM :
				   CESA_TDMA_SRC_IN_SRAM;

	while (sg && off >= sg_dma_len(sg)) {
		off -= sg_dma_len(sg);
		sg = sg_next(sg);
	}

	while (len && sg) {
		unsigned int sglen = sg_dma_len(sg);
		unsigned int chunk;
		dma_addr_t dram;
		int ret;

		if (unlikely(off >= sglen)) {
			off -= sglen;
			sg = sg_next(sg);
			continue;
		}
		chunk = min(len, sglen - off);
		dram = sg_dma_address(sg) + off;

		if (to_sram)
			ret = mv_cesa_dma_add_data_transfer(chain, sram_off,
							    dram, chunk,
							    xfer_flags,
							    gfp_flags);
		else
			ret = mv_cesa_dma_add_data_transfer(chain, dram,
							    sram_off, chunk,
							    xfer_flags,
							    gfp_flags);
		if (ret)
			return ret;

		sram_off += chunk;
		len -= chunk;
		off = 0;
		sg = sg_next(sg);
	}

	return len ? -EINVAL : 0;
}

static void mv_cesa_aead_dma_cleanup(struct aead_request *req)
{
	struct mv_cesa_aead_req *creq = aead_request_ctx(req);

	if (req->dst != req->src) {
		dma_unmap_sg(cesa_dev->dev, req->dst, creq->dst_nents,
			     DMA_FROM_DEVICE);
		dma_unmap_sg(cesa_dev->dev, req->src, creq->src_nents,
			     DMA_TO_DEVICE);
	} else {
		dma_unmap_sg(cesa_dev->dev, req->src, creq->src_nents,
			     creq->src_dma_dir);
	}
	mv_cesa_dma_cleanup(&creq->base);
}

static void mv_cesa_aead_cleanup(struct aead_request *req)
{
	struct mv_cesa_aead_req *creq = aead_request_ctx(req);
	struct mv_cesa_engine *engine = creq->base.engine;

	mv_cesa_aead_dma_cleanup(req);
	if (creq->icv_ready) {
		struct crypto_aead *tfm = crypto_aead_reqtfm(req);

		scatterwalk_map_and_copy(creq->orig_icv, req->dst,
					 creq->total_len,
					 crypto_aead_authsize(tfm), 1);
		creq->icv_ready = false;
	}
	atomic_sub(creq->total_len, &engine->load);
}

static void mv_cesa_aead_req_cleanup(struct crypto_async_request *req)
{
	mv_cesa_aead_cleanup(aead_request_cast(req));
}

static void mv_cesa_aead_step(struct crypto_async_request *req)
{
	struct aead_request *areq = aead_request_cast(req);
	struct mv_cesa_aead_req *creq = aead_request_ctx(areq);

	mv_cesa_dma_step(&creq->base);
}

static int mv_cesa_aead_process(struct crypto_async_request *req, u32 status)
{
	struct aead_request *areq = aead_request_cast(req);
	struct mv_cesa_aead_req *creq = aead_request_ctx(areq);

	return mv_cesa_dma_process(&creq->base, status);
}

static int mv_cesa_aead_complete(struct crypto_async_request *req)
{
	struct aead_request *areq = aead_request_cast(req);
	struct mv_cesa_aead_req *creq = aead_request_ctx(areq);
	struct crypto_aead *tfm = crypto_aead_reqtfm(areq);

	if (creq->is_decrypt) {
		struct mv_cesa_tdma_desc *last = creq->base.chain.last;
		unsigned int authsize = crypto_aead_authsize(tfm);

		if (likely(mv_cesa_op_is_cached(cesa_dev->dma, last->op)))
			dma_sync_single_for_cpu(cesa_dev->dev,
						le32_to_cpu(last->dst),
						authsize,
						DMA_BIDIRECTIONAL);

		if (crypto_memneq(creq->orig_icv, last->op, authsize))
			return -EBADMSG;
	} else if (creq->icv_to_dst) {
		struct mv_cesa_tdma_desc *last = creq->base.chain.last;
		unsigned int authsize = crypto_aead_authsize(tfm);

		if (likely(mv_cesa_op_is_cached(cesa_dev->dma, last->op)))
			dma_sync_single_for_cpu(cesa_dev->dev,
						le32_to_cpu(last->dst),
						authsize,
						DMA_BIDIRECTIONAL);

		memcpy(creq->orig_icv, last->op, authsize);
		creq->icv_ready = true;
	}

	return 0;
}

static const struct mv_cesa_req_ops mv_cesa_aead_req_ops = {
	.step = mv_cesa_aead_step,
	.process = mv_cesa_aead_process,
	.cleanup = mv_cesa_aead_req_cleanup,
	.complete = mv_cesa_aead_complete,
};

static int mv_cesa_aead_cra_init(struct crypto_aead *tfm)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct crypto_aead *fallback;

	ctx->base.ops = &mv_cesa_aead_req_ops;

	fallback = crypto_alloc_aead("authenc(hmac(sha1),cbc(aes))", 0,
				     CRYPTO_ALG_NEED_FALLBACK |
				     CRYPTO_ALG_KERN_DRIVER_ONLY);
	if (IS_ERR(fallback))
		return PTR_ERR(fallback);
	ctx->fallback = fallback;

	crypto_aead_set_reqsize(tfm, sizeof(struct mv_cesa_aead_req) +
				     crypto_aead_reqsize(fallback));
	return 0;
}

static void mv_cesa_aead_cra_exit(struct crypto_aead *tfm)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);

	crypto_free_aead(ctx->fallback);
	memzero_explicit(ctx, sizeof(*ctx));
}

static int mv_cesa_aead_setauthsize(struct crypto_aead *tfm,
				    unsigned int authsize)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);

	return crypto_aead_setauthsize(ctx->fallback, authsize);
}

static int mv_cesa_aead_setkey(struct crypto_aead *tfm, const u8 *key,
			       unsigned int keylen)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct crypto_authenc_keys keys;
	struct crypto_aes_ctx aes;
	struct hmac_sha1_key hkey;
	u32 base_cfg;
	int remaining, offset, i, ret;

	ret = crypto_authenc_extractkeys(&keys, key, keylen);
	if (ret)
		goto out;

	crypto_aead_clear_flags(ctx->fallback, CRYPTO_TFM_REQ_MASK);
	crypto_aead_set_flags(ctx->fallback,
			      crypto_aead_get_flags(tfm) & CRYPTO_TFM_REQ_MASK);
	ret = crypto_aead_setkey(ctx->fallback, key, keylen);
	if (ret)
		goto out;

	ret = aes_expandkey(&aes, keys.enckey, keys.enckeylen);
	if (ret)
		goto out;

	remaining = (aes.key_length - 16) / 4;
	offset = aes.key_length + 24 - remaining;
	for (i = 0; i < remaining; i++)
		aes.key_dec[4 + i] = aes.key_enc[offset + i];

	hmac_sha1_preparekey(&hkey, keys.authkey, keys.authkeylen);

	/* Pre-build complete 128-byte enc & dec op_ctx templates */
	memset(&ctx->enc_tmpl, 0, sizeof(ctx->enc_tmpl));
	memset(&ctx->dec_tmpl, 0, sizeof(ctx->dec_tmpl));

	base_cfg = CESA_SA_DESC_CFG_MACM_HMAC_SHA1 |
		   CESA_SA_DESC_CFG_CRYPTM_AES |
		   CESA_SA_DESC_CFG_CRYPTCM_CBC;
	if (aes.key_length == 24)
		base_cfg |= CESA_SA_DESC_CFG_AES_LEN_192;
	else if (aes.key_length == 32)
		base_cfg |= CESA_SA_DESC_CFG_AES_LEN_256;

	ctx->enc_base_cfg = base_cfg | CESA_SA_DESC_CFG_OP_CRYPT_MAC |
			    CESA_SA_DESC_CFG_DIR_ENC;
	ctx->dec_base_cfg = base_cfg | CESA_SA_DESC_CFG_OP_MAC_CRYPT |
			    CESA_SA_DESC_CFG_DIR_DEC;

	ctx->enc_tmpl.desc.config = cpu_to_le32(ctx->enc_base_cfg |
						CESA_SA_DESC_CFG_NOT_FRAG);
	ctx->dec_tmpl.desc.config = cpu_to_le32(ctx->dec_base_cfg |
						CESA_SA_DESC_CFG_NOT_FRAG);
	ctx->enc_tmpl.desc.enc_key_p = cpu_to_le32(CESA_SA_CRYPT_KEY_SRAM_OFFSET);
	ctx->dec_tmpl.desc.enc_key_p = cpu_to_le32(CESA_SA_CRYPT_KEY_SRAM_OFFSET);
	ctx->enc_tmpl.desc.enc_iv = cpu_to_le32(CESA_SA_CRYPT_IV_SRAM_OFFSET |
						(CESA_SA_CRYPT_IV_SRAM_OFFSET << 16));
	ctx->dec_tmpl.desc.enc_iv = ctx->enc_tmpl.desc.enc_iv;
	ctx->enc_tmpl.desc.mac_iv = cpu_to_le32(CESA_SA_AEAD_MAC_IIV_OFFSET |
						(CESA_SA_AEAD_MAC_OIV_OFFSET << 16));
	ctx->dec_tmpl.desc.mac_iv = ctx->enc_tmpl.desc.mac_iv;

	for (i = 0; i < aes.key_length / sizeof(u32); i++) {
		ctx->enc_tmpl.ctx.aead.key[i] = cpu_to_le32(aes.key_enc[i]);
		ctx->dec_tmpl.ctx.aead.key[i] = cpu_to_le32(aes.key_dec[i]);
	}
	for (i = 0; i < 5; i++) {
		__be32 iiv = cpu_to_be32(hkey.istate.h[i]);
		__be32 oiv = cpu_to_be32(hkey.ostate.h[i]);

		ctx->enc_tmpl.ctx.aead.inner_iv[i] = iiv;
		ctx->enc_tmpl.ctx.aead.outer_iv[i] = oiv;
		ctx->dec_tmpl.ctx.aead.inner_iv[i] = iiv;
		ctx->dec_tmpl.ctx.aead.outer_iv[i] = oiv;
	}

	hmac_sha1_zeroize_key(&hkey);
	memzero_explicit(&aes, sizeof(aes));
	ret = 0;
out:
	memzero_explicit(&keys, sizeof(keys));
	return ret;
}

static int mv_cesa_aead_fallback(struct aead_request *req, bool is_decrypt)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct mv_cesa_aead_req *creq = aead_request_ctx(req);
	struct aead_request *subreq = &creq->fallback_req;

	aead_request_set_tfm(subreq, ctx->fallback);
	aead_request_set_callback(subreq, req->base.flags,
				  req->base.complete, req->base.data);
	aead_request_set_crypt(subreq, req->src, req->dst,
			       req->cryptlen, req->iv);
	aead_request_set_ad(subreq, req->assoclen);

	return is_decrypt ? crypto_aead_decrypt(subreq) :
			    crypto_aead_encrypt(subreq);
}

static bool mv_cesa_aead_can_hw(struct aead_request *req, bool is_decrypt,
				unsigned int *cryptlen_out)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	unsigned int authsize = crypto_aead_authsize(tfm);
	unsigned int assoclen = req->assoclen;
	unsigned int cryptlen, total;

	if (!cesa_dev->caps->has_tdma ||
	    cesa_dev->sram_size <= CESA_SA_AEAD_DATA_OFFSET + 64)
		return false;

	if (is_decrypt) {
		if (req->cryptlen < authsize)
			return false;
		cryptlen = req->cryptlen - authsize;
	} else {
		cryptlen = req->cryptlen;
	}

	if (!cryptlen || !IS_ALIGNED(cryptlen, AES_BLOCK_SIZE))
		return false;

	if (!authsize || authsize > SHA1_DIGEST_SIZE)
		return false;

	total = assoclen + cryptlen;
	if (total > CESA_SA_DESC_MAC_SRC_TOTAL_LEN_MAX)
		return false;

	if (total <= CESA_SA_AEAD_MAX_SINGLE_SIZE) {
		if (!IS_ALIGNED(assoclen, 8))
			return false;
	} else {
		if (!IS_ALIGNED(assoclen, AES_BLOCK_SIZE) ||
		    assoclen >= CESA_SA_AEAD_MAX_FRAG_SIZE)
			return false;
	}

	*cryptlen_out = cryptlen;
	return true;
}

static bool mv_cesa_aead_build_fast_slot(struct aead_request *req,
					 struct mv_cesa_aead_ctx *ctx,
					 struct mv_cesa_aead_req *creq,
					 unsigned int assoclen,
					 unsigned int cryptlen,
					 unsigned int total,
					 unsigned int authsize,
					 bool is_decrypt)
{
	struct mv_cesa_fast_slot *slot;
	struct mv_cesa_tdma_desc *d;
	dma_addr_t slot_dma, desc_dma;
	struct scatterlist *sg;
	unsigned int idx = 0, rem, off, sram_off;
	u32 enc_off = CESA_SA_AEAD_DATA_OFFSET + assoclen;

	slot = mv_cesa_fast_slot_alloc(&slot_dma);
	if (unlikely(!slot))
		return false;

	/* Copy pre-built 128-byte op_ctx template directly into slot->op */
	slot->op = is_decrypt ? ctx->dec_tmpl : ctx->enc_tmpl;
	memcpy(slot->op.ctx.aead.iv, req->iv, AES_BLOCK_SIZE);
	slot->op.desc.enc_p = cpu_to_le32(enc_off | (enc_off << 16));
	slot->op.desc.enc_len = cpu_to_le32(cryptlen);
	slot->op.desc.mac_src_p = cpu_to_le32(CESA_SA_AEAD_DATA_OFFSET |
					      (total << 16));
	slot->op.desc.mac_digest = cpu_to_le32(CESA_SA_AEAD_MAC_DIG_OFFSET |
					       (total << 16));

	desc_dma = slot_dma + offsetof(struct mv_cesa_fast_slot, descs[0]);

	/* Desc 0: Load 128-byte op_ctx to SRAM 0x00 */
	d = &slot->descs[idx++];
	d->byte_cnt = cpu_to_le32(sizeof(slot->op) | BIT(31));
	d->src = cpu_to_le32(slot_dma);
	d->dst_dma = CESA_SA_CFG_SRAM_OFFSET;
	d->cur_dma = desc_dma;
	d->op = &slot->op;
	d->flags = CESA_TDMA_DST_IN_SRAM | CESA_TDMA_OP | CESA_TDMA_OP_RAW |
		   CESA_TDMA_FAST_SLOT;

	/* Input data transfers: req->src[0..total] -> SRAM 0xa0 */
	sg = req->src;
	rem = total;
	sram_off = CESA_SA_AEAD_DATA_OFFSET;
	while (rem && sg) {
		unsigned int sglen = sg_dma_len(sg);
		unsigned int chunk;

		if (unlikely(!sglen)) {
			sg = sg_next(sg);
			continue;
		}
		chunk = min(rem, sglen);
		if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS - 3))
			goto fail_slot;
		d = &slot->descs[idx++];
		d->byte_cnt = cpu_to_le32(chunk | BIT(31));
		d->src = cpu_to_le32(sg_dma_address(sg));
		d->dst_dma = sram_off;
		d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
		d->op = NULL;
		d->flags = CESA_TDMA_DST_IN_SRAM | CESA_TDMA_DATA;
		sram_off += chunk;
		rem -= chunk;
		sg = sg_next(sg);
	}
	if (unlikely(rem))
		goto fail_slot;

	/* Dummy launch descriptor */
	d = &slot->descs[idx++];
	d->byte_cnt = 0;
	d->src = 0;
	d->dst = 0;
	d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
	d->op = NULL;
	d->flags = CESA_TDMA_DUMMY;

	/* Output data transfers: SRAM -> req->dst */
	if (req->src == req->dst) {
		off = assoclen;
		rem = cryptlen;
		sram_off = enc_off;
	} else {
		off = 0;
		rem = total;
		sram_off = CESA_SA_AEAD_DATA_OFFSET;
	}
	sg = req->dst;
	while (rem && sg) {
		unsigned int sglen = sg_dma_len(sg);
		unsigned int chunk;

		if (unlikely(off >= sglen)) {
			off -= sglen;
			sg = sg_next(sg);
			continue;
		}
		chunk = min(rem, sglen - off);
		if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS - 1))
			goto fail_slot;
		d = &slot->descs[idx++];
		d->byte_cnt = cpu_to_le32(chunk | BIT(31));
		d->src_dma = sram_off;
		d->dst = cpu_to_le32(sg_dma_address(sg) + off);
		d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
		d->op = NULL;
		d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_DATA;
		sram_off += chunk;
		rem -= chunk;
		off = 0;
		sg = sg_next(sg);
	}
	if (unlikely(rem))
		goto fail_slot;

	/* Digest output */
	if (is_decrypt) {
		if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS))
			goto fail_slot;
		d = &slot->descs[idx++];
		d->byte_cnt = cpu_to_le32(authsize | BIT(31));
		d->src_dma = CESA_SA_AEAD_MAC_DIG_OFFSET;
		d->dst = cpu_to_le32(slot_dma);
		d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
		d->op = &slot->op;
		d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_RESULT;
	} else {
		off = total;
		rem = authsize;
		sram_off = CESA_SA_AEAD_MAC_DIG_OFFSET;
		sg = req->dst;
		while (rem && sg) {
			unsigned int sglen = sg_dma_len(sg);
			unsigned int chunk;

			if (unlikely(off >= sglen)) {
				off -= sglen;
				sg = sg_next(sg);
				continue;
			}
			chunk = min(rem, sglen - off);
			if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS))
				goto fail_slot;
			d = &slot->descs[idx++];
			d->byte_cnt = cpu_to_le32(chunk | BIT(31));
			d->src_dma = sram_off;
			d->dst = cpu_to_le32(sg_dma_address(sg) + off);
			d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
			d->op = NULL;
			d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_DATA;
			sram_off += chunk;
			rem -= chunk;
			off = 0;
			sg = sg_next(sg);
		}
		if (unlikely(rem))
			goto fail_slot;
	}

	/* Link contiguous descriptors */
	for (unsigned int k = 0; k < idx - 1; k++) {
		slot->descs[k].next = &slot->descs[k + 1];
		slot->descs[k].next_dma = cpu_to_le32(slot->descs[k + 1].cur_dma);
	}
	slot->descs[idx - 1].next = NULL;
	slot->descs[idx - 1].next_dma = 0;
	slot->descs[idx - 1].flags |= CESA_TDMA_END_OF_REQ;

	creq->base.chain.first = &slot->descs[0];
	creq->base.chain.last = &slot->descs[idx - 1];
	return true;

fail_slot:
	mv_cesa_fast_slot_free(slot);
	return false;
}

static int mv_cesa_aead_queue_req(struct aead_request *req, bool is_decrypt)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct mv_cesa_aead_req *creq = aead_request_ctx(req);
	struct mv_cesa_req *basereq = &creq->base;
	gfp_t flags = (req->base.flags & CRYPTO_TFM_REQ_MAY_SLEEP) ?
		      GFP_KERNEL : GFP_ATOMIC;
	unsigned int authsize = crypto_aead_authsize(tfm);
	unsigned int assoclen = req->assoclen;
	unsigned int cryptlen, total, dst_len;
	struct mv_cesa_op_ctx tmpl;
	struct mv_cesa_engine *engine;
	u32 base_cfg;
	unsigned int off = 0;
	bool mid_desc_loaded = false;
	int ret;

	if (!mv_cesa_aead_can_hw(req, is_decrypt, &cryptlen))
		return mv_cesa_aead_fallback(req, is_decrypt);

	total = assoclen + cryptlen;
	dst_len = is_decrypt ? total : (total + authsize);

	creq->is_decrypt = is_decrypt;
	creq->icv_to_dst = false;
	creq->icv_ready = false;
	creq->src_dma_dir = DMA_BIDIRECTIONAL;
	creq->total_len = total;
	basereq->chain.first = NULL;
	basereq->chain.last = NULL;

	if (is_decrypt)
		scatterwalk_map_and_copy(creq->orig_icv, req->src,
					 total, authsize, 0);

	if (req->src == req->dst) {
		creq->src_nents = sg_nents_for_len(req->src, total + authsize);
		if (creq->src_nents < 0)
			return creq->src_nents;
		creq->dst_nents = creq->src_nents;

		if (!dma_map_sg(cesa_dev->dev, req->src, creq->src_nents,
				DMA_BIDIRECTIONAL))
			return -ENOMEM;
	} else {
		creq->src_nents = sg_nents_for_len(req->src, total);
		if (creq->src_nents < 0)
			return creq->src_nents;
		creq->dst_nents = sg_nents_for_len(req->dst, dst_len);
		if (creq->dst_nents < 0)
			return creq->dst_nents;

		if (!dma_map_sg(cesa_dev->dev, req->src, creq->src_nents,
				DMA_TO_DEVICE))
			return -ENOMEM;

		if (!dma_map_sg(cesa_dev->dev, req->dst, creq->dst_nents,
				DMA_FROM_DEVICE)) {
			dma_unmap_sg(cesa_dev->dev, req->src, creq->src_nents,
				     DMA_TO_DEVICE);
			return -ENOMEM;
		}
	}

	/* Ultra-fast contiguous slot path for single-chunk IPsec packets */
	if (likely(total <= CESA_SA_AEAD_MAX_SINGLE_SIZE &&
		   creq->src_nents + creq->dst_nents <= 5 &&
		   mv_cesa_aead_build_fast_slot(req, ctx, creq, assoclen,
						cryptlen, total, authsize,
						is_decrypt)))
		goto submit;

	tmpl = is_decrypt ? ctx->dec_tmpl : ctx->enc_tmpl;
	base_cfg = is_decrypt ? ctx->dec_base_cfg : ctx->enc_base_cfg;
	memcpy(tmpl.ctx.aead.iv, req->iv, AES_BLOCK_SIZE);

	mv_cesa_tdma_desc_iter_init(&basereq->chain);

	if (total <= CESA_SA_AEAD_MAX_SINGLE_SIZE) {
		struct mv_cesa_op_ctx *op;
		u32 enc_off = CESA_SA_AEAD_DATA_OFFSET + assoclen;

		tmpl.desc.config = cpu_to_le32(base_cfg |
					       CESA_SA_DESC_CFG_NOT_FRAG);
		tmpl.desc.enc_p = cpu_to_le32(enc_off | (enc_off << 16));
		tmpl.desc.enc_len = cpu_to_le32(cryptlen);
		tmpl.desc.mac_src_p = cpu_to_le32(CESA_SA_AEAD_DATA_OFFSET |
						  (total << 16));
		tmpl.desc.mac_digest = cpu_to_le32(CESA_SA_AEAD_MAC_DIG_OFFSET |
						   (total << 16));

		op = mv_cesa_dma_add_op_sz(&basereq->chain, &tmpl,
					   sizeof(tmpl), CESA_TDMA_OP_RAW,
					   flags);
		if (IS_ERR(op)) {
			ret = PTR_ERR(op);
			goto err_free_tdma;
		}

		ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->src, 0,
					       CESA_SA_AEAD_DATA_OFFSET, total,
					       true, flags);
		if (ret)
			goto err_free_tdma;

		ret = mv_cesa_dma_add_dummy_launch(&basereq->chain, flags);
		if (ret)
			goto err_free_tdma;

		if (req->src == req->dst) {
			ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->dst,
						       assoclen, enc_off,
						       cryptlen, false, flags);
		} else {
			ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->dst,
						       0,
						       CESA_SA_AEAD_DATA_OFFSET,
						       total, false, flags);
		}
		if (ret)
			goto err_free_tdma;
	} else {
		/* Fragmented multi-chunk path (1856 B chunks) */
		while (off < total) {
			unsigned int rem = total - off;
			unsigned int chunk_len;
			unsigned int chunk_crypt;
			u32 enc_off;
			u32 frag_cfg;
			u32 mac_total = 0;
			bool need_op = true;

			if (off == 0) {
				chunk_len = CESA_SA_AEAD_MAX_FRAG_SIZE;
				chunk_crypt = chunk_len - assoclen;
				enc_off = CESA_SA_AEAD_DATA_OFFSET + assoclen;
				frag_cfg = CESA_SA_DESC_CFG_FIRST_FRAG;
			} else if (rem > CESA_SA_AEAD_MAX_FRAG_SIZE) {
				chunk_len = CESA_SA_AEAD_MAX_FRAG_SIZE;
				chunk_crypt = chunk_len;
				enc_off = CESA_SA_AEAD_DATA_OFFSET;
				frag_cfg = CESA_SA_DESC_CFG_MID_FRAG;
				if (mid_desc_loaded)
					need_op = false;
				mid_desc_loaded = true;
			} else {
				chunk_len = rem;
				chunk_crypt = rem;
				enc_off = CESA_SA_AEAD_DATA_OFFSET;
				frag_cfg = CESA_SA_DESC_CFG_LAST_FRAG;
				mac_total = total;
			}

			if (need_op) {
				struct mv_cesa_op_ctx *op;
				unsigned int op_sz = (off == 0) ? sizeof(tmpl) :
						     sizeof(tmpl.desc);

				tmpl.desc.config = cpu_to_le32(base_cfg |
							       frag_cfg);
				tmpl.desc.enc_p = cpu_to_le32(enc_off |
							      (enc_off << 16));
				tmpl.desc.enc_len = cpu_to_le32(chunk_crypt);
				tmpl.desc.mac_src_p =
					cpu_to_le32(CESA_SA_AEAD_DATA_OFFSET |
						    (mac_total << 16));
				tmpl.desc.mac_digest =
					cpu_to_le32(CESA_SA_AEAD_MAC_DIG_OFFSET |
						    (chunk_len << 16));

				op = mv_cesa_dma_add_op_sz(&basereq->chain,
							   &tmpl, op_sz,
							   CESA_TDMA_OP_RAW,
							   flags);
				if (IS_ERR(op)) {
					ret = PTR_ERR(op);
					goto err_free_tdma;
				}
			}

			ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->src,
						       off,
						       CESA_SA_AEAD_DATA_OFFSET,
						       chunk_len, true, flags);
			if (ret)
				goto err_free_tdma;

			ret = mv_cesa_dma_add_dummy_launch(&basereq->chain,
							   flags);
			if (ret)
				goto err_free_tdma;

			if (off == 0 && req->src == req->dst) {
				ret = mv_cesa_aead_add_sg_xfer(&basereq->chain,
							       req->dst,
							       assoclen,
							       enc_off,
							       chunk_crypt,
							       false, flags);
			} else {
				ret = mv_cesa_aead_add_sg_xfer(&basereq->chain,
							       req->dst, off,
							       CESA_SA_AEAD_DATA_OFFSET,
							       chunk_len, false,
							       flags);
			}
			if (ret)
				goto err_free_tdma;

			off += chunk_len;
		}
	}

	/* Emit digest output */
	if (is_decrypt) {
		ret = mv_cesa_dma_add_result_op(&basereq->chain,
						CESA_SA_AEAD_MAC_DIG_OFFSET,
						authsize,
						CESA_TDMA_SRC_IN_SRAM, flags);
	} else {
		ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->dst,
					       total,
					       CESA_SA_AEAD_MAC_DIG_OFFSET,
					       authsize, false, flags);
	}
	if (ret)
		goto err_free_tdma;

	basereq->chain.last->flags |= CESA_TDMA_END_OF_REQ;

submit:
	engine = mv_cesa_select_engine(total);
	basereq->engine = engine;
	mv_cesa_dma_prepare(basereq, engine);

	ret = mv_cesa_queue_req(&req->base, basereq);
	if (mv_cesa_req_needs_cleanup(&req->base, ret))
		mv_cesa_aead_cleanup(req);

	return ret;

err_free_tdma:
	mv_cesa_aead_dma_cleanup(req);
	return ret;
}

static int mv_cesa_aead_encrypt(struct aead_request *req)
{
	return mv_cesa_aead_queue_req(req, false);
}

static int mv_cesa_aead_decrypt(struct aead_request *req)
{
	return mv_cesa_aead_queue_req(req, true);
}

struct aead_alg mv_cesa_authenc_hmac_sha1_cbc_aes_alg = {
	.setkey = mv_cesa_aead_setkey,
	.setauthsize = mv_cesa_aead_setauthsize,
	.encrypt = mv_cesa_aead_encrypt,
	.decrypt = mv_cesa_aead_decrypt,
	.init = mv_cesa_aead_cra_init,
	.exit = mv_cesa_aead_cra_exit,
	.ivsize = AES_BLOCK_SIZE,
	.maxauthsize = SHA1_DIGEST_SIZE,
	.base = {
		.cra_name = "authenc(hmac(sha1),cbc(aes))",
		.cra_driver_name = "mv-authenc-hmac-sha1-cbc-aes",
		.cra_priority = 4000,
		.cra_flags = CRYPTO_ALG_ASYNC | CRYPTO_ALG_ALLOCATES_MEMORY |
			     CRYPTO_ALG_KERN_DRIVER_ONLY |
			     CRYPTO_ALG_NEED_FALLBACK,
		.cra_blocksize = AES_BLOCK_SIZE,
		.cra_ctxsize = sizeof(struct mv_cesa_aead_ctx),
		.cra_alignmask = 0,
		.cra_module = THIS_MODULE,
	},
};

/*
 * MAC-only single-pass AEAD for IPsec ESP-null: authenc(hmac(sha1),ecb(cipher_null)).
 * Uses CESA_SA_DESC_CFG_OP_MAC_ONLY with the compact 96-byte hash SRAM layout
 * (0x00 desc, 0x20 inner IV, 0x40 outer IV, 0x60 digest, 0x80..0x7ff data = 1920 B).
 * For in-place requests (req->src == req->dst), payload is never written back from
 * SRAM to DRAM and req->src is mapped DMA_TO_DEVICE only.
 */
static int mv_cesa_aead_null_cra_init(struct crypto_aead *tfm)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct crypto_aead *fallback;

	ctx->base.ops = &mv_cesa_aead_req_ops;

	fallback = crypto_alloc_aead("authenc(hmac(sha1),ecb(cipher_null))", 0,
				     CRYPTO_ALG_NEED_FALLBACK |
				     CRYPTO_ALG_KERN_DRIVER_ONLY);
	if (IS_ERR(fallback))
		return PTR_ERR(fallback);
	ctx->fallback = fallback;

	crypto_aead_set_reqsize(tfm, sizeof(struct mv_cesa_aead_req) +
				     crypto_aead_reqsize(fallback));
	return 0;
}

static int mv_cesa_aead_null_setkey(struct crypto_aead *tfm, const u8 *key,
				    unsigned int keylen)
{
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct crypto_authenc_keys keys;
	struct hmac_sha1_key hkey;
	int i, ret;

	ret = crypto_authenc_extractkeys(&keys, key, keylen);
	if (ret)
		goto out;

	if (keys.enckeylen != 0) {
		ret = -EINVAL;
		goto out;
	}

	crypto_aead_clear_flags(ctx->fallback, CRYPTO_TFM_REQ_MASK);
	crypto_aead_set_flags(ctx->fallback,
			      crypto_aead_get_flags(tfm) & CRYPTO_TFM_REQ_MASK);
	ret = crypto_aead_setkey(ctx->fallback, key, keylen);
	if (ret)
		goto out;

	hmac_sha1_preparekey(&hkey, keys.authkey, keys.authkeylen);

	memset(&ctx->enc_tmpl, 0, sizeof(ctx->enc_tmpl));
	ctx->enc_base_cfg = CESA_SA_DESC_CFG_OP_MAC_ONLY |
			    CESA_SA_DESC_CFG_MACM_HMAC_SHA1;
	ctx->enc_tmpl.desc.config = cpu_to_le32(ctx->enc_base_cfg |
						CESA_SA_DESC_CFG_NOT_FRAG);
	ctx->enc_tmpl.desc.mac_iv = cpu_to_le32(CESA_SA_MAC_IIV_SRAM_OFFSET |
						(CESA_SA_MAC_OIV_SRAM_OFFSET << 16));
	for (i = 0; i < 5; i++) {
		ctx->enc_tmpl.ctx.hash.iv[i] = cpu_to_be32(hkey.istate.h[i]);
		ctx->enc_tmpl.ctx.hash.iv[i + 8] = cpu_to_be32(hkey.ostate.h[i]);
	}

	hmac_sha1_zeroize_key(&hkey);
	ret = 0;
out:
	memzero_explicit(&keys, sizeof(keys));
	return ret;
}

static bool mv_cesa_aead_null_can_hw(struct aead_request *req, bool is_decrypt,
				     unsigned int *cryptlen_out)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	unsigned int authsize = crypto_aead_authsize(tfm);
	unsigned int cryptlen, total;

	if (!cesa_dev->caps->has_tdma ||
	    cesa_dev->sram_size <= CESA_SA_DATA_SRAM_OFFSET + 64)
		return false;

	if (is_decrypt) {
		if (req->cryptlen < authsize)
			return false;
		cryptlen = req->cryptlen - authsize;
	} else {
		cryptlen = req->cryptlen;
	}

	if (!authsize || authsize > SHA1_DIGEST_SIZE)
		return false;

	total = req->assoclen + cryptlen;
	if (!total || total > CESA_SA_DESC_MAC_SRC_TOTAL_LEN_MAX)
		return false;

	*cryptlen_out = cryptlen;
	return true;
}

static bool mv_cesa_aead_null_build_fast_slot(struct aead_request *req,
					      struct mv_cesa_aead_ctx *ctx,
					      struct mv_cesa_aead_req *creq,
					      unsigned int total,
					      unsigned int authsize,
					      bool is_decrypt)
{
	struct mv_cesa_fast_slot *slot;
	struct mv_cesa_tdma_desc *d;
	dma_addr_t slot_dma, desc_dma;
	struct scatterlist *sg;
	unsigned int idx = 0, rem, off, sram_off;

	slot = mv_cesa_fast_slot_alloc(&slot_dma);
	if (unlikely(!slot))
		return false;

	memcpy(&slot->op, &ctx->enc_tmpl, CESA_SA_MAC_OP_SIZE);
	slot->op.desc.mac_src_p = cpu_to_le32(CESA_SA_DATA_SRAM_OFFSET |
					      (total << 16));
	slot->op.desc.mac_digest = cpu_to_le32(CESA_SA_MAC_DIG_SRAM_OFFSET |
					       (total << 16));

	desc_dma = slot_dma + offsetof(struct mv_cesa_fast_slot, descs[0]);

	/* Desc 0: Load 96-byte MAC op_ctx to SRAM 0x00 */
	d = &slot->descs[idx++];
	d->byte_cnt = cpu_to_le32(CESA_SA_MAC_OP_SIZE | BIT(31));
	d->src = cpu_to_le32(slot_dma);
	d->dst_dma = CESA_SA_CFG_SRAM_OFFSET;
	d->cur_dma = desc_dma;
	d->op = &slot->op;
	d->flags = CESA_TDMA_DST_IN_SRAM | CESA_TDMA_OP | CESA_TDMA_OP_RAW |
		   CESA_TDMA_FAST_SLOT;

	/* Input data transfers: req->src[0..total] -> SRAM 0x80 */
	sg = req->src;
	rem = total;
	sram_off = CESA_SA_DATA_SRAM_OFFSET;
	while (rem && sg) {
		unsigned int sglen = sg_dma_len(sg);
		unsigned int chunk;

		if (unlikely(!sglen)) {
			sg = sg_next(sg);
			continue;
		}
		chunk = min(rem, sglen);
		if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS - 2))
			goto fail_slot;
		d = &slot->descs[idx++];
		d->byte_cnt = cpu_to_le32(chunk | BIT(31));
		d->src = cpu_to_le32(sg_dma_address(sg));
		d->dst_dma = sram_off;
		d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
		d->op = NULL;
		d->flags = CESA_TDMA_DST_IN_SRAM | CESA_TDMA_DATA;
		sram_off += chunk;
		rem -= chunk;
		sg = sg_next(sg);
	}
	if (unlikely(rem))
		goto fail_slot;

	/* Dummy launch descriptor */
	d = &slot->descs[idx++];
	d->byte_cnt = 0;
	d->src = 0;
	d->dst = 0;
	d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
	d->op = NULL;
	d->flags = CESA_TDMA_DUMMY;

	/* Out-of-place (e.g. sendfile/splice TX): copy payload SRAM -> req->dst */
	if (req->src != req->dst) {
		rem = total;
		sram_off = CESA_SA_DATA_SRAM_OFFSET;
		sg = req->dst;
		while (rem && sg) {
			unsigned int sglen = sg_dma_len(sg);
			unsigned int chunk;

			if (unlikely(!sglen)) {
				sg = sg_next(sg);
				continue;
			}
			chunk = min(rem, sglen);
			if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS - 1))
				goto fail_slot;
			d = &slot->descs[idx++];
			d->byte_cnt = cpu_to_le32(chunk | BIT(31));
			d->src_dma = sram_off;
			d->dst = cpu_to_le32(sg_dma_address(sg));
			d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
			d->op = NULL;
			d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_DATA;
			sram_off += chunk;
			rem -= chunk;
			sg = sg_next(sg);
		}
		if (unlikely(rem))
			goto fail_slot;
	}

	/* Digest output */
	if (is_decrypt || req->src == req->dst) {
		if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS))
			goto fail_slot;
		d = &slot->descs[idx++];
		d->byte_cnt = cpu_to_le32(authsize | BIT(31));
		d->src_dma = CESA_SA_MAC_DIG_SRAM_OFFSET;
		d->dst = cpu_to_le32(slot_dma);
		d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
		d->op = &slot->op;
		d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_RESULT;
	} else {
		off = total;
		rem = authsize;
		sram_off = CESA_SA_MAC_DIG_SRAM_OFFSET;
		sg = req->dst;
		while (rem && sg) {
			unsigned int sglen = sg_dma_len(sg);
			unsigned int chunk;

			if (unlikely(off >= sglen)) {
				off -= sglen;
				sg = sg_next(sg);
				continue;
			}
			chunk = min(rem, sglen - off);
			if (unlikely(idx >= CESA_FAST_SLOT_MAX_DESCS))
				goto fail_slot;
			d = &slot->descs[idx++];
			d->byte_cnt = cpu_to_le32(chunk | BIT(31));
			d->src_dma = sram_off;
			d->dst = cpu_to_le32(sg_dma_address(sg) + off);
			d->cur_dma = desc_dma + (idx - 1) * sizeof(*d);
			d->op = NULL;
			d->flags = CESA_TDMA_SRC_IN_SRAM | CESA_TDMA_DATA;
			sram_off += chunk;
			rem -= chunk;
			off = 0;
			sg = sg_next(sg);
		}
		if (unlikely(rem))
			goto fail_slot;
	}

	for (unsigned int k = 0; k < idx - 1; k++) {
		slot->descs[k].next = &slot->descs[k + 1];
		slot->descs[k].next_dma = cpu_to_le32(slot->descs[k + 1].cur_dma);
	}
	slot->descs[idx - 1].next = NULL;
	slot->descs[idx - 1].next_dma = 0;
	slot->descs[idx - 1].flags |= CESA_TDMA_END_OF_REQ;

	creq->base.chain.first = &slot->descs[0];
	creq->base.chain.last = &slot->descs[idx - 1];
	return true;

fail_slot:
	mv_cesa_fast_slot_free(slot);
	return false;
}

static int mv_cesa_aead_null_queue_req(struct aead_request *req,
				       bool is_decrypt)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	struct mv_cesa_aead_ctx *ctx = crypto_aead_ctx(tfm);
	struct mv_cesa_aead_req *creq = aead_request_ctx(req);
	struct mv_cesa_req *basereq = &creq->base;
	gfp_t flags = (req->base.flags & CRYPTO_TFM_REQ_MAY_SLEEP) ?
		      GFP_KERNEL : GFP_ATOMIC;
	unsigned int authsize = crypto_aead_authsize(tfm);
	unsigned int max_single = CESA_SA_SRAM_PAYLOAD_SIZE;
	unsigned int max_frag = max_single & ~63U;
	unsigned int cryptlen, total, dst_len;
	struct mv_cesa_op_ctx tmpl;
	struct mv_cesa_engine *engine;
	unsigned int off = 0;
	bool mid_desc_loaded = false;
	int ret;

	if (!mv_cesa_aead_null_can_hw(req, is_decrypt, &cryptlen))
		return mv_cesa_aead_fallback(req, is_decrypt);

	total = req->assoclen + cryptlen;
	dst_len = is_decrypt ? total : (total + authsize);

	creq->is_decrypt = is_decrypt;
	creq->icv_to_dst = (!is_decrypt && req->src == req->dst);
	creq->icv_ready = false;
	creq->src_dma_dir = DMA_TO_DEVICE;
	creq->total_len = total;
	basereq->chain.first = NULL;
	basereq->chain.last = NULL;

	if (is_decrypt)
		scatterwalk_map_and_copy(creq->orig_icv, req->src,
					 total, authsize, 0);

	if (req->src == req->dst) {
		creq->src_nents = sg_nents_for_len(req->src, total);
		if (creq->src_nents < 0)
			return creq->src_nents;
		creq->dst_nents = creq->src_nents;

		if (!dma_map_sg(cesa_dev->dev, req->src, creq->src_nents,
				DMA_TO_DEVICE))
			return -ENOMEM;
	} else {
		creq->src_nents = sg_nents_for_len(req->src, total);
		if (creq->src_nents < 0)
			return creq->src_nents;
		creq->dst_nents = sg_nents_for_len(req->dst, dst_len);
		if (creq->dst_nents < 0)
			return creq->dst_nents;

		if (!dma_map_sg(cesa_dev->dev, req->src, creq->src_nents,
				DMA_TO_DEVICE))
			return -ENOMEM;

		if (!dma_map_sg(cesa_dev->dev, req->dst, creq->dst_nents,
				DMA_FROM_DEVICE)) {
			dma_unmap_sg(cesa_dev->dev, req->src, creq->src_nents,
				     DMA_TO_DEVICE);
			return -ENOMEM;
		}
	}

	if (likely(total <= max_single &&
		   ((req->src == req->dst && creq->src_nents <= 5) ||
		    (req->src != req->dst && creq->src_nents + creq->dst_nents <= 5)) &&
		   mv_cesa_aead_null_build_fast_slot(req, ctx, creq, total,
						     authsize, is_decrypt)))
		goto submit;

	tmpl = ctx->enc_tmpl;
	mv_cesa_tdma_desc_iter_init(&basereq->chain);

	if (total <= max_single) {
		struct mv_cesa_op_ctx *op;

		tmpl.desc.config = cpu_to_le32(ctx->enc_base_cfg |
					       CESA_SA_DESC_CFG_NOT_FRAG);
		tmpl.desc.mac_src_p = cpu_to_le32(CESA_SA_DATA_SRAM_OFFSET |
						  (total << 16));
		tmpl.desc.mac_digest = cpu_to_le32(CESA_SA_MAC_DIG_SRAM_OFFSET |
						   (total << 16));

		op = mv_cesa_dma_add_op_sz(&basereq->chain, &tmpl,
					   CESA_SA_MAC_OP_SIZE,
					   CESA_TDMA_OP_RAW, flags);
		if (IS_ERR(op)) {
			ret = PTR_ERR(op);
			goto err_free_tdma;
		}

		ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->src, 0,
					       CESA_SA_DATA_SRAM_OFFSET, total,
					       true, flags);
		if (ret)
			goto err_free_tdma;

		ret = mv_cesa_dma_add_dummy_launch(&basereq->chain, flags);
		if (ret)
			goto err_free_tdma;

		if (req->src != req->dst) {
			ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->dst,
						       0,
						       CESA_SA_DATA_SRAM_OFFSET,
						       total, false, flags);
			if (ret)
				goto err_free_tdma;
		}
	} else {
		while (off < total) {
			unsigned int rem = total - off;
			unsigned int chunk_len;
			u32 frag_cfg;
			u32 mac_total = 0;
			bool need_op = true;

			if (off == 0) {
				chunk_len = max_frag;
				frag_cfg = CESA_SA_DESC_CFG_FIRST_FRAG;
			} else if (rem > max_frag) {
				chunk_len = max_frag;
				frag_cfg = CESA_SA_DESC_CFG_MID_FRAG;
				if (mid_desc_loaded)
					need_op = false;
				mid_desc_loaded = true;
			} else {
				chunk_len = rem;
				frag_cfg = CESA_SA_DESC_CFG_LAST_FRAG;
				mac_total = total;
			}

			if (need_op) {
				struct mv_cesa_op_ctx *op;
				unsigned int op_sz = (off == 0) ?
					CESA_SA_MAC_OP_SIZE : sizeof(tmpl.desc);

				tmpl.desc.config = cpu_to_le32(ctx->enc_base_cfg |
							       frag_cfg);
				tmpl.desc.mac_src_p =
					cpu_to_le32(CESA_SA_DATA_SRAM_OFFSET |
						    (mac_total << 16));
				tmpl.desc.mac_digest =
					cpu_to_le32(CESA_SA_MAC_DIG_SRAM_OFFSET |
						    (chunk_len << 16));

				op = mv_cesa_dma_add_op_sz(&basereq->chain,
							   &tmpl, op_sz,
							   CESA_TDMA_OP_RAW,
							   flags);
				if (IS_ERR(op)) {
					ret = PTR_ERR(op);
					goto err_free_tdma;
				}
			}

			ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->src,
						       off,
						       CESA_SA_DATA_SRAM_OFFSET,
						       chunk_len, true, flags);
			if (ret)
				goto err_free_tdma;

			ret = mv_cesa_dma_add_dummy_launch(&basereq->chain,
							   flags);
			if (ret)
				goto err_free_tdma;

			if (req->src != req->dst) {
				ret = mv_cesa_aead_add_sg_xfer(&basereq->chain,
							       req->dst, off,
							       CESA_SA_DATA_SRAM_OFFSET,
							       chunk_len, false,
							       flags);
				if (ret)
					goto err_free_tdma;
			}

			off += chunk_len;
		}
	}

	if (is_decrypt || req->src == req->dst) {
		ret = mv_cesa_dma_add_result_op(&basereq->chain,
						CESA_SA_MAC_DIG_SRAM_OFFSET,
						authsize,
						CESA_TDMA_SRC_IN_SRAM, flags);
	} else {
		ret = mv_cesa_aead_add_sg_xfer(&basereq->chain, req->dst,
					       total,
					       CESA_SA_MAC_DIG_SRAM_OFFSET,
					       authsize, false, flags);
	}
	if (ret)
		goto err_free_tdma;

	basereq->chain.last->flags |= CESA_TDMA_END_OF_REQ;

submit:
	engine = mv_cesa_select_engine(total);
	basereq->engine = engine;
	mv_cesa_dma_prepare(basereq, engine);

	ret = mv_cesa_queue_req(&req->base, basereq);
	if (mv_cesa_req_needs_cleanup(&req->base, ret))
		mv_cesa_aead_cleanup(req);

	return ret;

err_free_tdma:
	mv_cesa_aead_dma_cleanup(req);
	return ret;
}

static int mv_cesa_aead_null_encrypt(struct aead_request *req)
{
	return mv_cesa_aead_null_queue_req(req, false);
}

static int mv_cesa_aead_null_decrypt(struct aead_request *req)
{
	return mv_cesa_aead_null_queue_req(req, true);
}

struct aead_alg mv_cesa_authenc_hmac_sha1_null_alg = {
	.setkey = mv_cesa_aead_null_setkey,
	.setauthsize = mv_cesa_aead_setauthsize,
	.encrypt = mv_cesa_aead_null_encrypt,
	.decrypt = mv_cesa_aead_null_decrypt,
	.init = mv_cesa_aead_null_cra_init,
	.exit = mv_cesa_aead_cra_exit,
	.ivsize = 0,
	.maxauthsize = SHA1_DIGEST_SIZE,
	.base = {
		.cra_name = "authenc(hmac(sha1),ecb(cipher_null))",
		.cra_driver_name = "mv-authenc-hmac-sha1-ecb-cipher-null",
		.cra_priority = 4000,
		.cra_flags = CRYPTO_ALG_ASYNC | CRYPTO_ALG_ALLOCATES_MEMORY |
			     CRYPTO_ALG_KERN_DRIVER_ONLY |
			     CRYPTO_ALG_NEED_FALLBACK,
		.cra_blocksize = 1,
		.cra_ctxsize = sizeof(struct mv_cesa_aead_ctx),
		.cra_alignmask = 0,
		.cra_module = THIS_MODULE,
	},
};
