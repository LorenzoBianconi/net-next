/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026 by RISCstar Solutions Corporation.  All rights reserved.
 */

#ifndef __DWMAC_TC9564_H__
#define __DWMAC_TC9564_H__

#include <linux/bits.h>
#include <linux/ethtool.h>
#include <linux/log2.h>
#include <linux/types.h>

#include "common.h"

/* Only the first four TX queues have hardware checksum insertion (and thus
 * TSO); queues above that fall back to software checksumming.
 */
#define TC9564_TX_COE_QUEUES		4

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

#endif /* __DWMAC_TC9564_H__ */
