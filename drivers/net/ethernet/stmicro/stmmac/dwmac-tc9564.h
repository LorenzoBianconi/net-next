/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 by RISCstar Solutions Corporation.  All rights reserved.
 */

#ifndef __DWMAC_TC9564_H__
#define __DWMAC_TC9564_H__

#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/ethtool.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/log2.h>
#include <linux/types.h>
#include <linux/units.h>

#include "common.h"

/* eMAC registers used for DA-based queue -> DMA channel routing */
#define TC9564_EXT_REG			0x140
#define TC9564_EXT_DDS			BIT(7)
#define TC9564_MTL_RXQ_DMA_MAP0		0x1030
#define TC9564_MTL_Q0DDMACH		BIT(7)
#define TC9564_INDR_ACC_CTRL		0x700
#define TC9564_INDR_ACC_DATA		0x704
#define TC9564_INDR_ACC_RSVD		BIT(31)
#define TC9564_INDR_ACC_MSEL		GENMASK(19, 16)
#define TC9564_INDR_ACC_AOFF		GENMASK(15, 8)
#define TC9564_INDR_ACC_MASK		(TC9564_INDR_ACC_RSVD | \
					 TC9564_INDR_ACC_MSEL | \
					 TC9564_INDR_ACC_AOFF | \
					 TC9564_INDR_ACC_COM |  \
					 TC9564_INDR_ACC_AUTO)
#define TC9564_INDR_ACC_AUTO		BIT(5)
#define TC9564_INDR_ACC_COM		BIT(1)
#define TC9564_INDR_ACC_OB		BIT(0)

/* Only the first four TX queues have hardware checksum insertion (and thus
 * TSO); queues above that fall back to software checksumming.
 */
#define TC9564_TX_COE_QUEUES		4

static inline int tc9564_ind_acc_write(void __iomem *ioaddr, u32 offset, u32 val)
{
	u32 ctrl;
	int ret;

	ret = readl_poll_timeout_atomic(ioaddr + TC9564_INDR_ACC_CTRL, ctrl,
					!(ctrl & TC9564_INDR_ACC_OB),
					1, 10 * USEC_PER_MSEC);
	if (ret)
		return ret;

	writel(val, ioaddr + TC9564_INDR_ACC_DATA);

	ctrl = readl(ioaddr + TC9564_INDR_ACC_CTRL);
	ctrl &= ~TC9564_INDR_ACC_MASK;
	ctrl |= FIELD_PREP(TC9564_INDR_ACC_AOFF, offset);
	writel(ctrl, ioaddr + TC9564_INDR_ACC_CTRL);
	writel(ctrl | TC9564_INDR_ACC_OB, ioaddr + TC9564_INDR_ACC_CTRL);

	return readl_poll_timeout_atomic(ioaddr + TC9564_INDR_ACC_CTRL, ctrl,
					 !(ctrl & TC9564_INDR_ACC_OB),
					 1, 10 * USEC_PER_MSEC);
}

/* Same checks as stmmac_set_ringparam() */
static inline bool tc9564_ringparam_valid(const struct ethtool_ringparam *ring)
{
	return !ring->rx_mini_pending && !ring->rx_jumbo_pending &&
	       ring->rx_pending >= DMA_MIN_RX_SIZE &&
	       ring->rx_pending <= DMA_MAX_RX_SIZE &&
	       is_power_of_2(ring->rx_pending) &&
	       ring->tx_pending >= DMA_MIN_TX_SIZE &&
	       ring->tx_pending <= DMA_MAX_TX_SIZE &&
	       is_power_of_2(ring->tx_pending);
}

static inline void tc9564_enable_da_map(void __iomem *ioaddr)
{
	u32 val;

	val = readl(ioaddr + TC9564_EXT_REG) | TC9564_EXT_DDS;
	writel(val, ioaddr + TC9564_EXT_REG);

	val = readl(ioaddr + TC9564_MTL_RXQ_DMA_MAP0) | TC9564_MTL_Q0DDMACH;
	writel(val, ioaddr + TC9564_MTL_RXQ_DMA_MAP0);
}

#endif /* __DWMAC_TC9564_H__ */
