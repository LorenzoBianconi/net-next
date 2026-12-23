// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (C) 2026 by RISCstar Solutions Corporation.  All rights reserved.
 *
 * Derived from code having the following copyrights:
 * Copyright (C) 2011-2012  Vayavya Labs Pvt Ltd
 * Copyright (C) 2025 Toshiba Electronic Devices & Storage Corporation
 */

#include <linux/bitfield.h>
#include <linux/bitops.h>
#include <linux/interrupt.h>
#include <linux/iopoll.h>
#include <linux/irqdomain.h>
#include <linux/irqchip/chained_irq.h>
#include <linux/mfd/syscon.h>
#include <linux/mutex.h>
#include <linux/pcs/pcs-xpcs-regmap.h>
#include <linux/pcs/pcs-xpcs.h>
#include <linux/phy.h>
#include <linux/regmap.h>
#include <linux/rtnetlink.h>
#include <linux/stmmac.h>
#include <linux/types.h>
#include <linux/units.h>
#include <linux/unaligned.h>

#include <soc/toshiba/tc9564-dwmac.h>

#include "common.h"
#include "dwmac-tc9564-mbox.h"
#include "dwmac-tc9564.h"
#include "dwxgmac2.h"
#include "stmmac.h"
#include "stmmac_platform.h"

#define DRIVER_NAME			"dwmac-tc9564"

#define TC9564_PTP_CLOCK_RATE		(250 * HZ_PER_MHZ)

#define TC9564_RX_FIFO_SIZE		(46 * SZ_1K)
#define TC9564_TX_FIFO_SIZE		(46 * SZ_1K)

/* The broadcast and multicast frames are duplicated to multiple DMA
 * channels only if routed to the highest MTL RX queue.
 */
#define TC9564_MCBC_RXQ			7
#define TC9564_MCBC_RXQ_SIZE		SZ_4K
/* Minimum FIFO size of the MTL RX queues not used by the PF */
#define TC9564_RXQ_MIN_SIZE		256
#define TC9564_MCBC_RXQ_RSVD		(TC9564_MCBC_RXQ_SIZE + \
					 (TC9564_MCBC_RXQ - 1) * \
					 TC9564_RXQ_MIN_SIZE)

#define TC9564_NUM_VFS			(TC9564_MBOX_MSG_VF2 - \
					 TC9564_MBOX_MSG_VF0 + 1)
/* tc9564_data vf_active bit set while the shared eMAC is running */
#define TC9564_VF_ACTIVE_RUNNING	TC9564_NUM_VFS

/* tc9564_data events processed by tc9564_dwmac_work() */
enum {
	TC9564_PF_EVENT_LINK,	/* send the PF link state to the VFs */
};

/* Fields and values for the EMACTL registers */
#define EMAC_SP_SEL_MASK		GENMASK(3, 0)
#define SP_SEL_2500BASEX		4
#define SP_SEL_SGMII_1000M		5
#define SP_SEL_SGMII_100M		6
#define SP_SEL_SGMII_10M		7
#define EMAC_PHY_INF_SEL_MASK		GENMASK(5, 4)
#define PCS_CLK_PHY			1	/* Clock from PHY */
#define EMAC_INV_SGM_SIG_DET		BIT(6)	/* 1 = polarity inverted */
#define EMAC_LPIHWCLKEN			BIT(8)	/* 1 = low power mode */
#define EMAC_INIT_DONE			BIT(21)

/* Offset to the XPCS memory block, relative to the EMAC address range */
#define DWMAC_XPCS_OFFSET		0x3a00

/* Offset to the PMATOP memory block, relative to the EMAC address range */
#define DWMAC_PMATOP_OFFSET			0x4000

#define PMA_CML_GL_PM_CFG0			0x01b8

/*
 * Five sets three registers must be configured for PMA.  The HWT_REFCLK
 * registers are each separated by 0x14 bytes.  The Common0 configuration
 * registers are separated by 0x8 bytes.
 */
#define PMA_REG_COUNT				5

#define PMA_HWT_REFCK_R_EN			0x1080
#define PMA_HWT_REFCK_TERM_EN			0x1090
#define PMA_HWT_REFCK_STRIDE			0x0014

#define PMA_COMM_CFG_0_1			0x1888
#define PMA_COMM_CFG_0_1_STRIDE			0x0008

/* PMA_COMM_CFG_0_1 fields (WRITE_MASK is a field name) */
#define COMM_CFG_WRITE_MASK_MASK		GENMASK(16, 9)
#define WRITE_MASK_VALUE			0xf7	/* Power-on value */
#define COMM_CFG_ENABLE				BIT(8)
#define COMM_CFG_WRITE_DATA_MASK		GENMASK(7, 0)
#define WRITE_DATA_VALUE			0x04	/* Power-on value */

#define REG_RSC_MNG_ID_ADDR			0x2000
#define RSC_MNG_FN_TYPE_MASK			BIT(16)
#define RSC_MNG_VF_FN_MASK			GENMASK(11, 8)
#define RSC_MNG_PF_FN_MASK			GENMASK(3, 0)

#define TC9564_PF_MAX_ID			1

enum {
	RESET_ID_MAC,
	RESET_ID_XPCS,
	RESET_ID_PMA,
};

static const char * const tc9564_reset_names[] = {
	[RESET_ID_MAC] = "mac-reset",
	[RESET_ID_XPCS] = "xpcs-reset",
	[RESET_ID_PMA] = "pma-reset",
};

/**
 * struct tc9564_data - Toshiba-specific platform data
 * @dev:		Device pointer
 * @ioaddr:		Pointer to mapped eMAC memory
 * @plat:		Pointer to our stmmac platform data
 * @resets:		Reset controller bulk array
 * @clocks:		Clock controller bulk array
 * @clock_count:	Number of valid elements in the clock array
 * @config_regmap:	Regmap used to access eMAC configuration registers
 * @emac_ctl_offset:	Offset of the eMAC control register within the regmap
 * @res:		Structure passed to stmmac_dvr_probe()
 * @mbox_irq:		PF <-> VF mailbox interrupt
 * @mbox_lock:		Serialize the mailbox requests sent by the PF
 * @ind_acc_lock:	Serialize the indirect accesses to the XDCS table and
 *			the DA-based routing configuration, programmed both
 *			by tc9564_set_filter() and on VF requests
 * @vf_active:		Registered VFs, to notify before stopping the eMAC
 *			(bit n = VF n), and TC9564_VF_ACTIVE_RUNNING set while
 *			the shared eMAC is running and the VFs can register
 * @work:		Process the deferred @events
 * @events:		Pending TC9564_PF_EVENT_* bits
 * @link_pending:	VFs to notify about the PF link state (bit n = VF n)
 * @netdev_nb:		PF netdev notifier, to track the PF link changes
 * @netdev_nn:		PF netdev notifier netns tracking
 * @desc:		DMA descriptor data used by mac_device_info
 * @dma:		DMA operations data used by mac_device_info
 * @ndev_ops:		netdev operations wrapping stmmac_netdev_ops
 * @stmmac_ethtool_ops:	stmmac ethtool operations
 * @ethtool_ops:	ethtool operations wrapping @stmmac_ethtool_ops
 */
struct tc9564_data {
	struct device *dev;
	void __iomem *ioaddr;
	struct plat_stmmacenet_data *plat;
	struct reset_control_bulk_data resets[ARRAY_SIZE(tc9564_reset_names)];
	struct clk_bulk_data *clocks;
	u32 clock_count;

	int id;

	struct regmap *br_regmap;
	struct regmap *sram_regmap;
	u32 sram_offset;
	struct regmap *config_regmap;
	u32 emac_ctl_offset;

	int mbox_irq;
	/* Serialize the mailbox requests sent by the PF */
	struct mutex mbox_lock;
	unsigned long vf_active;
	/* Serialize the XDCS table indirect accesses */
	spinlock_t ind_acc_lock;

	struct work_struct work;
	unsigned long events;
	unsigned long link_pending;
	struct notifier_block netdev_nb;
	struct netdev_net_notifier netdev_nn;

	/* This field is data passed to stmmac_dvr_probe() */
	struct stmmac_resources res;

	/* These two fields are used by the mac_device_info structure */
	struct stmmac_desc_ops desc;
	struct stmmac_dma_ops dma;
	struct stmmac_ops mac;

	struct net_device_ops ndev_ops;
	const struct ethtool_ops *stmmac_ethtool_ops;
	struct ethtool_ops ethtool_ops;
};

struct tc9564_mac_speed {
	phy_interface_t phy_interface;
	int speed;
	u32 sp_sel;
};

static struct tc9564_mac_speed mac_speed[] = {
	{ PHY_INTERFACE_MODE_2500BASEX,	SPEED_2500,  SP_SEL_2500BASEX },
	{ PHY_INTERFACE_MODE_SGMII,	SPEED_1000,  SP_SEL_SGMII_1000M },
	{ PHY_INTERFACE_MODE_SGMII,	SPEED_100,   SP_SEL_SGMII_100M },
	{ PHY_INTERFACE_MODE_SGMII,	SPEED_10,    SP_SEL_SGMII_10M },
};

/* TC9564 uses indirect addressing so this need only describe a 1KiB range */
static const struct regmap_config xpcs_regmap_config = {
	.reg_bits	= 32,
	.val_bits	= 32,
	.reg_base	= 0x00,		/* Minimum XPCS reg offset */
	.max_register	= 0xff,		/* Register DW_VR_CSR_VIEWPORT */
	.reg_shift	= REGMAP_UPSHIFT(2),
};

/**
 * tc9564_pma_init() - Initialize PMA
 * @td:	bsp_priv pointer
 *
 * Initialize (or re-initialize) the PMA, configure the clocks and wait for the
 * eMAC to be ready.
 */
static void tc9564_pma_init(struct tc9564_data *td)
{
	struct reset_control *rstc = td->resets[RESET_ID_PMA].rstc;
	struct regmap *regmap = td->config_regmap;
	void __iomem *pmatop;
	u32 val;
	int ret;
	u32 i;

	/*
	 * When we re-initialize the PMA then the reset will already have
	 * been deasserted. We must make sure the PMA reset is asserted
	 * before we change the clock settings.
	 */
	WARN_ON(reset_control_assert(rstc));

	pmatop = td->res.addr + DWMAC_PMATOP_OFFSET;

	/* Power on CML buffer (0 = normal mode, 1 = power down) */
	writel(0, pmatop + PMA_CML_GL_PM_CFG0);

	/* This value switches clock from C0_REFCK to CLK_REF_I */
	val = u32_encode_bits(WRITE_MASK_VALUE, COMM_CFG_WRITE_MASK_MASK);
	val |= COMM_CFG_ENABLE;
	val |= u32_encode_bits(WRITE_DATA_VALUE, COMM_CFG_WRITE_DATA_MASK);

	for (i = 0; i < PMA_REG_COUNT; i++) {
		u32 offset =  i * PMA_HWT_REFCK_STRIDE;

		/* Disable C0_REFCK and 100 ohm termination */
		writel(0, pmatop + PMA_HWT_REFCK_R_EN + offset);
		writel(0, pmatop + PMA_HWT_REFCK_TERM_EN + offset);

		/* Switch clock from C0_REFCK to CLK_REF_I */
		offset =  i * PMA_COMM_CFG_0_1_STRIDE;
		writel(val, pmatop + PMA_COMM_CFG_0_1 + offset);
	}

	WARN_ON(reset_control_deassert(rstc));

	ret = regmap_read_poll_timeout(regmap, td->emac_ctl_offset,
				       val, val & EMAC_INIT_DONE, 50, 1000000);
	WARN(ret, "timeout waiting for MAC init done\n");
}

static int tc9564_mac_speed_select(struct tc9564_data *td,
				   phy_interface_t interface, int speed)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(mac_speed); i++) {
		if (mac_speed[i].phy_interface != interface)
			continue;

		if (speed == mac_speed[i].speed || speed == SPEED_UNKNOWN)
			return mac_speed[i].sp_sel;
	}
	dev_err(td->dev, "%s/%d unsupported\n", phy_modes(interface), speed);

	return -EOPNOTSUPP;
}

static void tc9564_mac_configure(struct tc9564_data *td,
				 phy_interface_t interface, int speed)
{
	struct regmap *regmap = td->config_regmap;
	u32 offset = td->emac_ctl_offset;
	int sp_sel;
	u32 val;

	sp_sel = tc9564_mac_speed_select(td, interface, speed);
	if (sp_sel < 0)
		return;

	/* No error checking needed for MMIO regmap */
	regmap_read(regmap, offset, &val);
	val |= EMAC_LPIHWCLKEN;
	val &= ~EMAC_INV_SGM_SIG_DET;
	val = u32_replace_bits(val, PCS_CLK_PHY, EMAC_PHY_INF_SEL_MASK);
	val = u32_replace_bits(val, sp_sel, EMAC_SP_SEL_MASK);
	regmap_write(regmap, offset, val);
}

static void tc9564_mac_enable(struct tc9564_data *td)
{
	WARN_ON(clk_bulk_prepare_enable(td->clock_count, td->clocks));

	WARN_ON(reset_control_deassert(td->resets[RESET_ID_MAC].rstc));

	tc9564_mac_configure(td, td->plat->phy_interface, SPEED_UNKNOWN);
	tc9564_pma_init(td);

	WARN_ON(reset_control_deassert(td->resets[RESET_ID_XPCS].rstc));
}

static void tc9564_mac_disable(struct tc9564_data *td)
{
	WARN_ON(reset_control_bulk_assert(ARRAY_SIZE(td->resets), td->resets));

	clk_bulk_disable_unprepare(td->clock_count, td->clocks);
}

/*
 * Override method for dwxgmac301_dma_ops->init_rx_chan
 *
 * This differs from the dwxgmac301_dma_ops->init_rx_chan by translating the DMA
 * address for TC9564 internal bus. The window that provides DMA access to PCI
 * is linearly mapped at 0x10_0000_0000.
 */
static void tc9564_dma_init_rx_chan(struct stmmac_priv *priv,
				    void __iomem *ioaddr,
				    struct stmmac_dma_cfg *dma_cfg,
				    dma_addr_t phy, u32 chan)
{
	u64 translated = phy + TC9564_SLV00_SRC_ADDR;

	dwxgmac2_dma_init_rx_chan(priv, ioaddr, dma_cfg, phy, chan);

	writel(upper_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_RxDESC_HADDR(chan));
	writel(lower_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_RxDESC_LADDR(chan));
}

/* Override method for dwxgmac301_dma_ops->init_tx_chan */
static void tc9564_dma_init_tx_chan(struct stmmac_priv *priv,
				    void __iomem *ioaddr,
				    struct stmmac_dma_cfg *dma_cfg,
				    dma_addr_t phy, u32 chan)
{
	u64 translated = phy + TC9564_SLV00_SRC_ADDR;

	dwxgmac2_dma_init_tx_chan(priv, ioaddr, dma_cfg, phy, chan);

	writel(upper_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_TxDESC_HADDR(chan));
	writel(lower_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_TxDESC_LADDR(chan));
}

/* Override method for dwxgmac210_desc_ops->set_addr */
static void tc9564_desc_set_addr(struct dma_desc *p, dma_addr_t addr)
{
	u64 translated = addr + TC9564_SLV00_SRC_ADDR;

	p->des0 = cpu_to_le32(lower_32_bits(translated));
	p->des1 = cpu_to_le32(upper_32_bits(translated));
}

/* eMAC registers used for DA-based queue -> DMA channel routing */
#define TC9564_EXT_REG			0x140
#define TC9564_EXT_DDS			BIT(7)
#define TC9564_MTL_RXQ_DMA_MAP0		0x1030
#define TC9564_MTL_Q0DDMACH		BIT(7)
#define TC9564_RXQ_OMCBCQ		BIT(20)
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

static int tc9564_ind_acc_write(void __iomem *ioaddr, u32 offset, u32 val)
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

static int tc9564_ind_acc_read(void __iomem *ioaddr, u32 offset, u32 *val)
{
	u32 ctrl;
	int ret;

	ret = readl_poll_timeout_atomic(ioaddr + TC9564_INDR_ACC_CTRL, ctrl,
					!(ctrl & TC9564_INDR_ACC_OB),
					1, 10 * USEC_PER_MSEC);
	if (ret)
		return ret;

	ctrl = readl(ioaddr + TC9564_INDR_ACC_CTRL);
	ctrl &= ~TC9564_INDR_ACC_MASK;
	ctrl |= FIELD_PREP(TC9564_INDR_ACC_AOFF, offset) | TC9564_INDR_ACC_COM;
	writel(ctrl, ioaddr + TC9564_INDR_ACC_CTRL);
	writel(ctrl | TC9564_INDR_ACC_OB, ioaddr + TC9564_INDR_ACC_CTRL);

	ret = readl_poll_timeout_atomic(ioaddr + TC9564_INDR_ACC_CTRL, ctrl,
					!(ctrl & TC9564_INDR_ACC_OB),
					1, 10 * USEC_PER_MSEC);
	if (ret)
		return ret;

	*val = readl(ioaddr + TC9564_INDR_ACC_DATA);

	return 0;
}

static void tc9564_enable_da_map(void __iomem *ioaddr)
{
	u32 val;

	val = readl(ioaddr + TC9564_EXT_REG) | TC9564_EXT_DDS;
	writel(val, ioaddr + TC9564_EXT_REG);

	val = readl(ioaddr + TC9564_MTL_RXQ_DMA_MAP0) | TC9564_MTL_Q0DDMACH;
	writel(val, ioaddr + TC9564_MTL_RXQ_DMA_MAP0);
}

/* Override method for dwxgmac210_desc_ops->set_sec_addr */
static void tc9564_desc_set_sec_addr(struct dma_desc *p, dma_addr_t addr,
				     bool is_valid)
{
	u64 translated = addr + TC9564_SLV00_SRC_ADDR;

	p->des2 = cpu_to_le32(lower_32_bits(translated));
	p->des3 = cpu_to_le32(upper_32_bits(translated));
}

#define TC9564_BC_ADDR_SLOT		6
#define TC9564_MC_ADDR_SLOT		(TC9564_BC_ADDR_SLOT + 1)
static void tc9564_set_bc_filter(struct stmmac_priv *priv)
{
	static const u8 baddr[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	struct tc9564_data *td = priv->plat->bsp_priv;
	unsigned long vf_active = READ_ONCE(td->vf_active);
	u32 max_chan, bmask = BIT(0);
	int i, ret;

	lockdep_assert_held(&td->ind_acc_lock);

	max_chan = max(priv->plat->tx_queues_to_use,
		       priv->plat->rx_queues_to_use);
	for (i = 0; i < TC9564_MAX_ID_VF; i++) {
		if (vf_active & BIT(i))
			bmask |= BIT(max_chan + i);
	}

	stmmac_set_umac_addr(priv, priv->hw, baddr, TC9564_BC_ADDR_SLOT);

	ret = tc9564_ind_acc_write(priv->ioaddr, TC9564_BC_ADDR_SLOT, bmask);
	if (ret)
		netdev_warn(priv->dev, "failed to set broadcast XDCS: %d\n",
			    ret);
}

static void tc9564_set_filter(struct mac_device_info *hw, struct net_device *dev,
			      struct netdev_hw_addr_list *uc,
			      struct netdev_hw_addr_list *mc)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	u32 chan = priv->plat->rx_queues_cfg[0].chan;
	struct tc9564_data *td = priv->plat->bsp_priv;
	void __iomem *ioaddr = hw->pcsr;
	int i, ret;

	guard(spinlock_bh)(&td->ind_acc_lock);

	tc9564_enable_da_map(ioaddr);

	/* Leave the slots reserved for VF MAC filters untouched */
	__dwxgmac2_set_filter(hw, dev, uc, mc, TC9564_MBOX_MSG_VF0);

	/* PF unicast filters use the same DMA channel as the legacy queue */
	for (i = 0; i < TC9564_MBOX_MSG_VF0; i++) {
		ret = tc9564_ind_acc_write(ioaddr, i, BIT(chan));
		if (ret)
			netdev_warn(dev, "failed to set XDCS: %d\n", ret);
	}

	tc9564_set_bc_filter(priv);
}

static void tc9564_core_init(struct mac_device_info *hw, struct net_device *dev)
{
	void __iomem *ioaddr = hw->pcsr;
	u32 val;

	dwxgmac210_ops.core_init(hw, dev);

	val = readl(ioaddr + XGMAC_MTL_RXQ_OPMODE(TC9564_MCBC_RXQ));
	val &= ~XGMAC_RQS;
	val |= FIELD_PREP(XGMAC_RQS,
			  TC9564_MCBC_RXQ_SIZE / TC9564_RXQ_MIN_SIZE - 1);
	val |= XGMAC_RSF;
	writel(val, ioaddr + XGMAC_MTL_RXQ_OPMODE(TC9564_MCBC_RXQ));

	val = readl(ioaddr + XGMAC_RXQ_CTRL0);
	val &= ~XGMAC_RXQEN(TC9564_MCBC_RXQ);
	val |= 0x2 << XGMAC_RXQEN_SHIFT(TC9564_MCBC_RXQ);
	writel(val, ioaddr + XGMAC_RXQ_CTRL0);

	/* DA based DMA channel selection, default to the PF channel 0 */
	val = readl(ioaddr + XGMAC_MTL_RXQ_DMA_MAP1);
	val &= ~XGMAC_QxMDMACH(TC9564_MCBC_RXQ - 4);
	val |= XGMAC_QDDMACH << XGMAC_QxMDMACH_SHIFT(TC9564_MCBC_RXQ - 4);
	writel(val, ioaddr + XGMAC_MTL_RXQ_DMA_MAP1);

	val = readl(ioaddr + XGMAC_RXQ_CTRL1);
	val &= ~XGMAC_MCBCQ;
	val |= FIELD_PREP(XGMAC_MCBCQ, TC9564_MCBC_RXQ);
	val |= XGMAC_MCBCQEN | TC9564_RXQ_OMCBCQ;
	writel(val, ioaddr + XGMAC_RXQ_CTRL1);
}

static int tc9564_pcs_init(struct stmmac_priv *priv)
{
	void __iomem *emac = priv->ioaddr;
	struct regmap *xpcs_regmap;
	void __iomem *xpcs_addr;
	struct dw_xpcs *xpcs;

	xpcs_addr = emac + DWMAC_XPCS_OFFSET;
	xpcs_regmap = devm_regmap_init_mmio(priv->device, xpcs_addr,
					    &xpcs_regmap_config);
	if (IS_ERR(xpcs_regmap))
		return PTR_ERR(xpcs_regmap);

	xpcs = devm_xpcs_regmap_register(priv->device, xpcs_regmap);
	if (IS_ERR(xpcs))
		return PTR_ERR(xpcs);

	xpcs_config_eee_mult_fact(xpcs, priv->plat->mult_fact_100ns);
	priv->hw->phylink_pcs = xpcs_to_phylink_pcs(xpcs);

	return 0;
}

static struct phylink_pcs *tc9564_select_pcs(struct stmmac_priv *priv,
					     phy_interface_t interface)
{
	return priv->hw->phylink_pcs;
}

static void tc9564_fix_mac_speed(void *bsp_priv, phy_interface_t interface,
				 int speed, unsigned int mode)
{
	struct tc9564_data *td = bsp_priv;

	tc9564_mac_configure(td, interface, speed);
	tc9564_pma_init(td);
}

/* Assign the DMA channels following the PF ones to the VFs */
/* Assign the DMA channels following the PF ones to the VFs. Clear the other
 * channels, since the PF queue number can be changed at runtime.
 */
static void tc9564_rsc_mng_init(struct tc9564_data *td, u32 max_chan)
{
	u32 val;
	int i;

	for (i = 0; i < RSC_MNG_MAX_DMA_CHAN; i++) {
		val = i >= max_chan && i < max_chan + TC9564_MAX_ID_VF ?
		      i + 1 - max_chan : 0;
		regmap_update_bits(td->br_regmap, REG_RSC_MNG_CTRL_ADDR,
				   RSC_MNG_DMA_CHAN_MASK(i),
				   field_prep(RSC_MNG_DMA_CHAN_MASK(i), val));
	}
}

static int tc9564_dwmac_suspend(struct device *dev, void *bsp_priv)
{
	struct tc9564_data *td = bsp_priv;

	if (td->mbox_irq > 0)
		disable_irq(td->mbox_irq);
	tc9564_mac_disable(td);

	return 0;
}

static int tc9564_dwmac_resume(struct device *dev, void *bsp_priv)
{
	struct tc9564_data *td = bsp_priv;

	tc9564_mac_enable(td);
	/* The channel assignment may be lost if the device was powered off */
	tc9564_rsc_mng_init(td, max(td->plat->tx_queues_to_use,
				    td->plat->rx_queues_to_use));
	if (td->mbox_irq > 0)
		enable_irq(td->mbox_irq);

	return 0;
}

static int tc9564_dwmac_mbox_get_index(struct tc9564_data *td,
				       enum tc9564_mbox_msg_type src)
{
	static const int pf_vf_mbox_map[][3] = {
		{  5,  7,  9 }, /* PF0 <-> VF0x */
		{ 13, 15, 17 }, /* PF1 <-> VF1x */
	};
	int index = src - TC9564_MBOX_MSG_VF0;

	if (index < 0)
		return -EINVAL;

	return pf_vf_mbox_map[td->id][src - TC9564_MBOX_MSG_VF0];
}

static int tc9564_dwmac_mbox_trigger_irq(struct tc9564_data *td,
					 enum tc9564_mbox_msg_type src)
{
	u32 val;

	regmap_read(td->br_regmap, REG_RSC_MNG_INT_CTRL_ADDR, &val);

	switch (src) {
	case TC9564_MBOX_MSG_MCU:
		val |= RSC_MCU_IRQ_MASK;
		break;
	case TC9564_MBOX_MSG_VF2:
		val |= RSC_VF2_IRQ_MASK;
		break;
	case TC9564_MBOX_MSG_VF1:
		val |= RSC_VF1_IRQ_MASK;
		break;
	case TC9564_MBOX_MSG_VF0:
		val |= RSC_VF0_IRQ_MASK;
		break;
	case TC9564_MBOX_MSG_PF0:
	case TC9564_MBOX_MSG_PF1:
		val |= RSC_PF_IRQ_MASK;
		break;
	default:
		return -EINVAL;
	}
	regmap_write(td->br_regmap, REG_RSC_MNG_INT_CTRL_ADDR, val);

	return 0;
}

#define TC9564_MBOX_MSG_LEN(_n)		((_n) / sizeof(u32))

static int tc9564_dwmac_mbox_get_reply(struct tc9564_data *td,
				       struct tc9564_mbox_msg *msg, u32 offset)
{
	int ret;

	/* The peer writes the ack type after the reply payload. The ack
	 * type is in the first word, and the regmap reads the words in
	 * order, so the payload is read after the ack type.
	 */
	ret = regmap_bulk_read(td->sram_regmap, offset, msg->ack.d,
			       TC9564_MBOX_MSG_LEN(sizeof(msg->ack)));
	if (ret)
		return ret;

	return msg->ack.tlv.type;
}

static int tc9564_dwmac_mbox_write(struct tc9564_data *td,
				   struct tc9564_mbox_msg *msg,
				   enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_mbox_get_index(td, src);
	u32 offset = td->sram_offset;

	if (index < 0)
		return index;

	/* The ack field carries the reply to the peer requests, so do not
	 * overwrite it sending a request.
	 */
	offset += index * sizeof(*msg) + sizeof(msg->ack);
	return regmap_bulk_write(td->sram_regmap, offset, msg->data.d,
				 TC9564_MBOX_MSG_LEN(sizeof(msg->data)));
}

static int tc9564_dwmac_mbox_write_ack(struct tc9564_data *td,
				       struct tc9564_mbox_msg *msg,
				       enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_mbox_get_index(td, src);
	u32 offset = td->sram_offset;

	if (index < 0)
		return index;

	offset += index * sizeof(*msg);
	return regmap_bulk_write(td->sram_regmap, offset, msg->ack.d,
				 TC9564_MBOX_MSG_LEN(sizeof(msg->ack)));
}

static u32 tc9564_dwmac_vf_chan(struct tc9564_data *td,
				enum tc9564_mbox_msg_type src)
{
	return max(td->plat->tx_queues_to_use, td->plat->rx_queues_to_use) +
	       src - TC9564_MBOX_MSG_VF0;
}

static int tc9564_dwmac_set_vf_filter(struct tc9564_data *td,
				      struct stmmac_priv *priv, const u8 *addr,
				      enum tc9564_mbox_msg_type src)
{
	int ret;

	guard(spinlock_bh)(&td->ind_acc_lock);

	tc9564_enable_da_map(priv->ioaddr);
	stmmac_set_umac_addr(priv, priv->hw, addr, src);

	ret = tc9564_ind_acc_write(priv->ioaddr, src,
				   BIT(tc9564_dwmac_vf_chan(td, src)));
	if (ret)
		return ret;

	tc9564_set_bc_filter(priv);

	return 0;
}

static void tc9564_disable_addr_slot(void __iomem *ioaddr, int slot)
{
	/* The address is latched in the RX clock domain on the low register
	 * write
	 */
	writel(0, ioaddr + XGMAC_ADDRx_HIGH(slot));
	writel(0, ioaddr + XGMAC_ADDRx_LOW(slot));
}

static u32 tc9564_vfs_chan_mask(struct tc9564_data *td, unsigned long vfs)
{
	u32 mask = 0;
	int i;

	for_each_set_bit(i, &vfs, TC9564_NUM_VFS)
		mask |= BIT(tc9564_dwmac_vf_chan(td, TC9564_MBOX_MSG_VF0 + i));

	return mask;
}

static int tc9564_mc_slot_count(struct tc9564_data *td)
{
	return min_t(int, td->plat->unicast_filter_entries, XGMAC_ADDR_MAX);
}

static int tc9564_dwmac_add_vf_mc(struct tc9564_data *td,
				  struct stmmac_priv *priv, const u8 *addr,
				  enum tc9564_mbox_msg_type src)
{
	unsigned int vf = src - TC9564_MBOX_MSG_VF0;
	void __iomem *ioaddr = priv->ioaddr;
	int i, ret, slot = -1;
	bool found = false;
	u32 mask;

	guard(spinlock_bh)(&td->ind_acc_lock);

	/* Checked under the lock, see tc9564_dwmac_flush_vf_mc() */
	if (!test_bit(vf, &td->vf_active))
		return -ENETDOWN;

	for (i = TC9564_MC_ADDR_SLOT; i < tc9564_mc_slot_count(td); i++) {
		u8 cur[ETH_ALEN];

		if (!(readl(ioaddr + XGMAC_ADDRx_HIGH(i)) & XGMAC_AE)) {
			if (slot < 0)
				slot = i;
			continue;
		}

		stmmac_get_umac_addr(priv, priv->hw, cur, i);
		if (ether_addr_equal(cur, addr)) {
			slot = i;
			found = true;
			break;
		}
	}
	if (slot < 0)
		return -ENOSPC;

	mask = tc9564_vfs_chan_mask(td, BIT(vf));
	if (found) {
		u32 cur_mask;

		ret = tc9564_ind_acc_read(ioaddr, slot, &cur_mask);
		if (ret)
			return ret;

		if ((cur_mask & mask) == mask)
			return 0;

		mask |= cur_mask;
	} else {
		/* The multicast frames are duplicated to the PF too */
		mask |= BIT(td->plat->rx_queues_cfg[0].chan);
	}

	ret = tc9564_ind_acc_write(ioaddr, slot, mask);
	if (ret)
		return ret;

	if (!found)
		stmmac_set_umac_addr(priv, priv->hw, addr, slot);

	return 0;
}

static void tc9564_dwmac_flush_vf_mc(struct tc9564_data *td,
				     unsigned long vfs)
{
	u32 all_vfs = tc9564_vfs_chan_mask(td, GENMASK(TC9564_NUM_VFS - 1, 0));
	u32 vf_mask = tc9564_vfs_chan_mask(td, vfs);
	void __iomem *ioaddr = td->res.addr;
	int i, ret;

	if (!vf_mask)
		return;

	/* The registration is checked under the same lock on add */
	guard(spinlock_bh)(&td->ind_acc_lock);

	for (i = TC9564_MC_ADDR_SLOT; i < tc9564_mc_slot_count(td); i++) {
		u32 mask;

		if (!(readl(ioaddr + XGMAC_ADDRx_HIGH(i)) & XGMAC_AE))
			continue;

		ret = tc9564_ind_acc_read(ioaddr, i, &mask);
		if (ret) {
			dev_warn(td->dev, "failed to get multicast XDCS: %d\n",
				 ret);
			continue;
		}

		if (!(mask & vf_mask))
			continue;

		mask &= ~vf_mask;
		if (!(mask & all_vfs)) {
			tc9564_disable_addr_slot(ioaddr, i);
			continue;
		}

		ret = tc9564_ind_acc_write(ioaddr, i, mask);
		if (ret)
			dev_warn(td->dev, "failed to set multicast XDCS: %d\n",
				 ret);
	}
}

static void tc9564_dwmac_clear_vf_filter(struct tc9564_data *td,
					 struct stmmac_priv *priv,
					 enum tc9564_mbox_msg_type src)
{
	tc9564_dwmac_flush_vf_mc(td, BIT(src - TC9564_MBOX_MSG_VF0));

	guard(spinlock_bh)(&td->ind_acc_lock);

	tc9564_disable_addr_slot(priv->ioaddr, src);
	tc9564_set_bc_filter(priv);
}

static void tc9564_dwmac_notify_vfs_link(struct tc9564_data *td,
					 unsigned long vfs)
{
	int i;

	for_each_set_bit(i, &vfs, TC9564_NUM_VFS)
		set_bit(i, &td->link_pending);
	/* Order the VF bits before the event, see tc9564_dwmac_work() */
	smp_mb__before_atomic();
	set_bit(TC9564_PF_EVENT_LINK, &td->events);
	schedule_work(&td->work);
}

static int tc9564_dwmac_mbox_read(struct tc9564_data *td,
				  enum tc9564_mbox_msg_type src)
{
	int err = 0, ret, index = tc9564_dwmac_mbox_get_index(td, src);
	struct tc9564_mbox_msg msg = {};
	u32 offset = td->sram_offset;

	if (index < 0)
		return index;

	offset += (index + TC9564_MBOX_PF_READ_RQ_MSG_OFF) * sizeof(msg);
	ret = regmap_bulk_read(td->sram_regmap, offset, &msg,
			       TC9564_MBOX_MSG_LEN(sizeof(msg)));
	if (ret)
		return ret;

	memset(&msg.ack, 0, sizeof(msg.ack));
	switch (msg.data.tlv.type) {
	case TC9564_MBOX_OP_ADD_MAC_ADDR: {
		struct net_device *ndev = dev_get_drvdata(td->dev);
		struct stmmac_priv *priv = netdev_priv(ndev);
		u8 addr[ETH_ALEN];

		if (msg.data.tlv.len != TC9564_MBOX_OP_ADD_MAC_ADDR_LEN ||
		    src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2) {
			err = -EINVAL;
			break;
		}

		/* The VF channel is assigned on TC9564_MBOX_OP_VF_REGISTER */
		if (!test_bit(src - TC9564_MBOX_MSG_VF0, &td->vf_active)) {
			err = -ENETDOWN;
			break;
		}

		ether_addr_copy(addr, msg.data.p);
		err = tc9564_dwmac_set_vf_filter(td, priv, addr, src);
		break;
	}
	case TC9564_MBOX_OP_ADD_MC_ADDR: {
		struct net_device *ndev = dev_get_drvdata(td->dev);

		if (msg.data.tlv.len != TC9564_MBOX_OP_MC_ADDR_LEN ||
		    src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2 ||
		    !is_multicast_ether_addr(msg.data.p) ||
		    is_broadcast_ether_addr(msg.data.p)) {
			err = -EINVAL;
			break;
		}

		err = tc9564_dwmac_add_vf_mc(td, netdev_priv(ndev), msg.data.p,
					     src);
		break;
	}
	case TC9564_MBOX_OP_FLUSH_MC:
		if (src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2) {
			err = -EINVAL;
			break;
		}

		tc9564_dwmac_flush_vf_mc(td, BIT(src - TC9564_MBOX_MSG_VF0));
		break;
	case TC9564_MBOX_OP_PING:
		/* The VF probe checks the PF driver is bound */
		break;
	case TC9564_MBOX_OP_VF_REGISTER: {
		unsigned long vf_active;

		if (src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2) {
			err = -EINVAL;
			break;
		}

		/* TC9564_VF_ACTIVE_RUNNING is checked together with the
		 * registration, so the VF is either notified by
		 * tc9564_dwmac_notify_vfs_down() or rejected here.
		 */
		vf_active = READ_ONCE(td->vf_active);
		do {
			if (!(vf_active & BIT(TC9564_VF_ACTIVE_RUNNING))) {
				err = -ENETDOWN;
				break;
			}
		} while (!try_cmpxchg(&td->vf_active, &vf_active,
				      vf_active | BIT(src - TC9564_MBOX_MSG_VF0)));
		if (err)
			break;

		msg.ack.p[0] = tc9564_dwmac_vf_chan(td, src);
		msg.ack.tlv.len = TC9564_MBOX_OP_VF_REGISTER_LEN;
		/* The VF gets the PF link state once registered */
		tc9564_dwmac_notify_vfs_link(td, BIT(src - TC9564_MBOX_MSG_VF0));
		break;
	}
	case TC9564_MBOX_OP_GET_MTU: {
		struct net_device *ndev = dev_get_drvdata(td->dev);

		if (src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2) {
			err = -EINVAL;
			break;
		}

		/* The PF MTU does not change while the VF is registered */
		if (!test_bit(src - TC9564_MBOX_MSG_VF0, &td->vf_active)) {
			err = -ENETDOWN;
			break;
		}

		put_unaligned_le16(READ_ONCE(ndev->mtu), msg.ack.p);
		msg.ack.tlv.len = TC9564_MBOX_OP_GET_MTU_LEN;
		break;
	}
	case TC9564_MBOX_OP_VF_RELEASE: {
		struct net_device *ndev = dev_get_drvdata(td->dev);

		if (src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2) {
			err = -EINVAL;
			break;
		}

		/* The VF releases its DMA channel before stopping it: stop
		 * routing the VF frames, they would block the MTL RX queues.
		 */
		if (test_and_clear_bit(src - TC9564_MBOX_MSG_VF0,
				       &td->vf_active))
			tc9564_dwmac_clear_vf_filter(td, netdev_priv(ndev), src);
		break;
	}
	case TC9564_MBOX_OP_ACK_MSG:
		dev_dbg(td->dev, "received ack\n");
		return 0;
	default:
		err = -EOPNOTSUPP;
		break;
	}

	/* Reply even to the rejected requests, so the peer does not wait
	 * for the mbox timeout.
	 */
	msg.ack.tlv.type = err ? TC9564_MBOX_REPLY_NACK : TC9564_MBOX_REPLY_ACK;
	ret = tc9564_dwmac_mbox_write_ack(td, &msg, src);

	return err ? err : ret;
}

static int tc9564_dwmac_mbox_send_msg(struct tc9564_data *td,
				      struct tc9564_mbox_msg *msg,
				      enum tc9564_mbox_msg_type src)
{
	u32 ack[TC9564_MBOX_MSG_LEN(TC9564_MBOX_ACK_SIZE)] = {};
	int ret, index = tc9564_dwmac_mbox_get_index(td, src);
	u32 offset = td->sram_offset;

	lockdep_assert_held(&td->mbox_lock);

	if (index < 0)
		return index;

	/* Clear the stale ack so the reply to a previous request is not
	 * consumed. The clear is ordered before the peer interrupt by the
	 * regmap write in tc9564_dwmac_mbox_trigger_irq().
	 */
	offset += (index + TC9564_MBOX_PF_READ_ACK_MSG_OFF) * sizeof(*msg);
	ret = regmap_bulk_write(td->sram_regmap, offset, ack, ARRAY_SIZE(ack));
	if (ret)
		return ret;

	ret = tc9564_dwmac_mbox_write(td, msg, src);
	if (ret)
		return ret;

	ret = tc9564_dwmac_mbox_trigger_irq(td, src);
	if (ret)
		return ret;

	return offset;
}

static int tc9564_dwmac_mbox_send_wait_msg(struct tc9564_data *td,
					   struct tc9564_mbox_msg *msg,
					   enum tc9564_mbox_msg_type src,
					   u64 timeout_us)
{
	int val, ret, offset;

	guard(mutex)(&td->mbox_lock);

	offset = tc9564_dwmac_mbox_send_msg(td, msg, src);
	if (offset < 0)
		return offset;

	/* The peer reply is carried by the ack field */
	ret = read_poll_timeout(tc9564_dwmac_mbox_get_reply, val, val,
				USEC_PER_MSEC, timeout_us,
				false, td, msg, offset);
	if (ret) /* no reply from the peer */
		return ret;

	if (val < 0)
		return val;

	return val == TC9564_MBOX_REPLY_ACK ? 0 : -EIO;
}

static void tc9564_dwmac_notify_vfs_down(struct tc9564_data *td)
{
	unsigned long vf_active;
	int i, ret;

	/* Reject the new registrations and unregister all the VFs in a single
	 * atomic update. The VFs register again through
	 * TC9564_MBOX_OP_VF_REGISTER once they receive TC9564_MBOX_OP_PF_READY.
	 */
	vf_active = xchg(&td->vf_active, 0);
	tc9564_dwmac_flush_vf_mc(td, vf_active & GENMASK(TC9564_NUM_VFS - 1, 0));

	for_each_set_bit(i, &vf_active, TC9564_NUM_VFS) {
		struct tc9564_mbox_msg msg = {
			.data = {
				.tlv = {
					.type = TC9564_MBOX_OP_PF_DOWN,
				},
			},
		};

		ret = tc9564_dwmac_mbox_send_wait_msg(td, &msg,
						      TC9564_MBOX_MSG_VF0 + i,
						      TC9564_MBOX_PF_DOWN_TIMEOUT_US);
		if (ret)
			dev_warn(td->dev, "VF%d did not ack PF down: %d\n",
				 i, ret);
	}
}

static void tc9564_dwmac_notify_vfs_ready(struct tc9564_data *td)
{
	int i, ret;

	/* Order the eMAC configuration before accepting the registrations */
	smp_mb__before_atomic();
	set_bit(TC9564_VF_ACTIVE_RUNNING, &td->vf_active);

	if (td->mbox_irq <= 0)
		return;

	for (i = TC9564_MBOX_MSG_VF0; i <= TC9564_MBOX_MSG_VF2; i++) {
		struct tc9564_mbox_msg msg = {
			.data = {
				.tlv = {
					.type = TC9564_MBOX_OP_PF_READY,
				},
			},
		};

		scoped_guard(mutex, &td->mbox_lock)
			ret = tc9564_dwmac_mbox_send_msg(td, &msg, i);
		if (ret < 0)
			dev_dbg(td->dev, "failed to notify VF%d: %d\n",
				i - TC9564_MBOX_MSG_VF0, ret);
	}
}

/* Every path into stmmac_hw_setup() runs the eMAC software reset, that wipes
 * the VF configuration, through stmmac_reset(): stop the VFs first.
 */
static int tc9564_dwmac_fix_soc_reset(struct stmmac_priv *priv)
{
	struct tc9564_data *td = priv->plat->bsp_priv;

	tc9564_dwmac_notify_vfs_down(td);

	return td->dma.reset(priv->ioaddr);
}

/* The VFs can run only while the PF netdev is running, since stmmac
 * configures the shared eMAC in ndo_open and disables it in ndo_stop.
 */
static int tc9564_dwmac_open(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	int ret;

	ret = stmmac_netdev_ops.ndo_open(dev);
	if (ret)
		return ret;

	/* The VFs process PF_READY with RTNL held, so after the PF
	 * __dev_open() has configured the rx mode as well.
	 */
	tc9564_dwmac_notify_vfs_ready(priv->plat->bsp_priv);

	return 0;
}

static int tc9564_dwmac_stop(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);

	tc9564_dwmac_notify_vfs_down(priv->plat->bsp_priv);

	return stmmac_netdev_ops.ndo_stop(dev);
}

/* The callbacks below restart the PF interface through the stmmac
 * open/release, bypassing ndo_open/ndo_stop: the stmmac release disables
 * the shared MAC before the eMAC reset notifies the VFs, and the VFs are
 * never restarted. Stop the VFs before the restart and restart them once
 * the shared eMAC is configured again. The VFs are restarted even if the
 * stmmac callback fails, since the PF interface is still running.
 */
static int tc9564_dwmac_change_mtu(struct net_device *dev, int new_mtu)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_data *td = priv->plat->bsp_priv;
	bool restart;
	int ret;

	/* stmmac_change_mtu() restarts the interface only if the old or the
	 * new MTU is above ETH_DATA_LEN, and it does not support jumbo frames
	 * with XDP.
	 */
	restart = netif_running(dev) &&
		  (dev->mtu > ETH_DATA_LEN || new_mtu > ETH_DATA_LEN) &&
		  !(stmmac_xdp_is_enabled(priv) && new_mtu > ETH_DATA_LEN);
	if (restart)
		tc9564_dwmac_notify_vfs_down(td);

	ret = stmmac_netdev_ops.ndo_change_mtu(dev, new_mtu);

	if (restart)
		tc9564_dwmac_notify_vfs_ready(td);

	return ret;
}

static int tc9564_dwmac_bpf(struct net_device *dev, struct netdev_bpf *bpf)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_data *td = priv->plat->bsp_priv;
	bool restart;
	int ret;

	/* stmmac_xdp_set_prog() restarts the interface only when an XDP
	 * program is installed or removed, and it does not support jumbo
	 * frames.
	 */
	restart = bpf->command == XDP_SETUP_PROG && netif_running(dev) &&
		  !!priv->xdp_prog != !!bpf->prog &&
		  !(bpf->prog && dev->mtu > ETH_DATA_LEN);
	if (restart)
		tc9564_dwmac_notify_vfs_down(td);

	ret = stmmac_netdev_ops.ndo_bpf(dev, bpf);

	if (restart)
		tc9564_dwmac_notify_vfs_ready(td);

	return ret;
}

static int tc9564_dwmac_set_ringparam(struct net_device *dev,
				      struct ethtool_ringparam *ring,
				      struct kernel_ethtool_ringparam *kring,
				      struct netlink_ext_ack *extack)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_data *td = priv->plat->bsp_priv;
	bool running = netif_running(dev);
	int ret;

	if (!tc9564_ringparam_valid(ring))
		return -EINVAL;

	if (running)
		tc9564_dwmac_notify_vfs_down(td);

	ret = td->stmmac_ethtool_ops->set_ringparam(dev, ring, kring, extack);

	if (running)
		tc9564_dwmac_notify_vfs_ready(td);

	return ret;
}

static int tc9564_dwmac_set_channels(struct net_device *dev,
				     struct ethtool_channels *chan)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_data *td = priv->plat->bsp_priv;
	bool running = netif_running(dev);
	u32 max_chan;
	int ret;

	/* The VFs use the DMA channels following the PF ones */
	max_chan = max(chan->rx_count, chan->tx_count);
	if (max_chan + TC9564_MAX_ID_VF > RSC_MNG_MAX_DMA_CHAN)
		return -EINVAL;

	if (chan->rx_count > priv->dma_cap.number_rx_queues ||
	    chan->tx_count > priv->dma_cap.number_tx_queues ||
	    !chan->rx_count || !chan->tx_count)
		return -EINVAL;

	/* The VFs register again once restarted, so they get the new DMA
	 * channel in the TC9564_MBOX_OP_VF_REGISTER reply.
	 */
	if (running)
		tc9564_dwmac_notify_vfs_down(td);

	tc9564_rsc_mng_init(td, max_chan);
	ret = td->stmmac_ethtool_ops->set_channels(dev, chan);
	if (ret) /* restore the channel assignment of the PF queue number */
		tc9564_rsc_mng_init(td, max(td->plat->tx_queues_to_use,
					    td->plat->rx_queues_to_use));

	if (running)
		tc9564_dwmac_notify_vfs_ready(td);

	return ret;
}

static int tc9564_dwmac_set_pauseparam(struct net_device *dev,
				       struct ethtool_pauseparam *pause)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_data *td = priv->plat->bsp_priv;
	int ret;

	ret = td->stmmac_ethtool_ops->set_pauseparam(dev, pause);
	/* A pause change does not always bounce the PF link */
	if (!ret)
		tc9564_dwmac_notify_vfs_link(td, GENMASK(TC9564_NUM_VFS - 1, 0));

	return ret;
}

/*
 * Use mac_setup to apply the override methods above.
 *
 * The memory for the modified ops structures is pre-allocated as part of
 * struct tc9564_data.
 */
static int tc9564_mac_setup(void *apriv, struct mac_device_info *mac)
{
	struct stmmac_priv *priv = apriv;
	struct tc9564_data *td;
	int ret;

	td = priv->plat->bsp_priv;

	/* dwxgmac301_dma_ops needs extending to provide DMA address translation */
	td->dma = dwxgmac301_dma_ops;
	td->dma.init_rx_chan = tc9564_dma_init_rx_chan;
	td->dma.init_tx_chan = tc9564_dma_init_tx_chan;
	mac->dma = &td->dma;

	/* dwxgmac210_desc_ops also needs extending for the same reason */
	td->desc = dwxgmac210_desc_ops;
	td->desc.set_addr = tc9564_desc_set_addr;
	td->desc.set_sec_addr = tc9564_desc_set_sec_addr;
	mac->desc = &td->desc;

	priv->hw = mac;

	ret = dwxgmac2_setup(priv);
	if (ret)
		return ret;

	td->mac = dwxgmac210_ops;
	td->mac.core_init = tc9564_core_init;
	td->mac.set_filter = tc9564_set_filter;
	mac->mac = &td->mac;

	/* Notify the VFs when the PF configures and stops the shared eMAC */
	td->ndev_ops = stmmac_netdev_ops;
	td->ndev_ops.ndo_open = tc9564_dwmac_open;
	td->ndev_ops.ndo_stop = tc9564_dwmac_stop;
	td->ndev_ops.ndo_change_mtu = tc9564_dwmac_change_mtu;
	td->ndev_ops.ndo_bpf = tc9564_dwmac_bpf;
	priv->dev->netdev_ops = &td->ndev_ops;

	td->stmmac_ethtool_ops = priv->dev->ethtool_ops;
	td->ethtool_ops = *td->stmmac_ethtool_ops;
	td->ethtool_ops.set_ringparam = tc9564_dwmac_set_ringparam;
	td->ethtool_ops.set_channels = tc9564_dwmac_set_channels;
	td->ethtool_ops.set_pauseparam = tc9564_dwmac_set_pauseparam;
	priv->dev->ethtool_ops = &td->ethtool_ops;

	return 0;
}

static void tc9564_dwmac_mbox_process(struct tc9564_data *td,
				      enum tc9564_mbox_msg_type src)
{
	if (tc9564_dwmac_mbox_read(td, src))
		dev_dbg(td->dev, "failed to process mbox msg from %d\n", src);
}

static irqreturn_t tc9564_dwmac_mbox_irq_thread(int irq, void *data)
{
	struct tc9564_data *td = data;
	u32 val;

	regmap_read(td->br_regmap, REG_RSC_MNG_INT_ST_ADDR, &val);
	val &= RSC_ST_IRQ_STATUS_MASK;
	if (!val)
		return IRQ_NONE;

	/* Clear only the pending sources, so a request posted in the
	 * meantime is not lost.
	 */
	regmap_write(td->br_regmap, REG_RSC_MNG_INT_ST_ADDR, val);

	if (val & RSC_ST_IRQ_MCU_MASK)
		tc9564_dwmac_mbox_process(td, TC9564_MBOX_MSG_MCU);
	if (val & RSC_ST_IRQ_VF2_MASK)
		tc9564_dwmac_mbox_process(td, TC9564_MBOX_MSG_VF2);
	if (val & RSC_ST_IRQ_VF1_MASK)
		tc9564_dwmac_mbox_process(td, TC9564_MBOX_MSG_VF1);
	if (val & RSC_ST_IRQ_VF0_MASK)
		tc9564_dwmac_mbox_process(td, TC9564_MBOX_MSG_VF0);
	if (val & RSC_ST_IRQ_PF_MASK)
		tc9564_dwmac_mbox_process(td, td->id ? TC9564_MBOX_MSG_PF1
						     : TC9564_MBOX_MSG_PF0);

	return IRQ_HANDLED;
}

static void tc9564_dwmac_send_vfs_link(struct tc9564_data *td)
{
	struct net_device *ndev = dev_get_drvdata(td->dev);
	struct ethtool_pauseparam pause = {};
	struct ethtool_link_ksettings ks;
	u8 p[TC9564_MBOX_OP_PHY_LINK_LEN];
	unsigned long pending;
	int i, ret;
	bool link;

	rtnl_lock();

	pending = xchg(&td->link_pending, 0);
	ret = __ethtool_get_link_ksettings(ndev, &ks);
	ndev->ethtool_ops->get_pauseparam(ndev, &pause);
	link = netif_carrier_ok(ndev);

	rtnl_unlock();

	if (ret) {
		dev_warn(td->dev, "failed to get the link settings: %d\n", ret);
		return;
	}

	put_unaligned_le32(ks.base.speed, &p[TC9564_MBOX_PHY_LINK_SPEED]);
	p[TC9564_MBOX_PHY_LINK_DUPLEX] = ks.base.duplex;
	p[TC9564_MBOX_PHY_LINK_AUTONEG] = ks.base.autoneg;
	p[TC9564_MBOX_PHY_LINK_PORT] = ks.base.port;
	p[TC9564_MBOX_PHY_LINK_FLAGS] =
		(link ? TC9564_MBOX_PHY_LINK_F_UP : 0) |
		(pause.autoneg ? TC9564_MBOX_PHY_LINK_F_PAUSE_AN : 0) |
		(pause.rx_pause ? TC9564_MBOX_PHY_LINK_F_RX_PAUSE : 0) |
		(pause.tx_pause ? TC9564_MBOX_PHY_LINK_F_TX_PAUSE : 0);
	p[TC9564_MBOX_PHY_LINK_MDIX] = ks.base.eth_tp_mdix;
	p[TC9564_MBOX_PHY_LINK_MDIX_CTRL] = ks.base.eth_tp_mdix_ctrl;
	p[TC9564_MBOX_PHY_LINK_MS_CFG] = ks.base.master_slave_cfg;
	p[TC9564_MBOX_PHY_LINK_MS_STATE] = ks.base.master_slave_state;

	for_each_set_bit(i, &pending, TC9564_NUM_VFS) {
		struct tc9564_mbox_msg msg = {
			.data = {
				.tlv = {
					.type = TC9564_MBOX_OP_PHY_LINK,
					.len = TC9564_MBOX_OP_PHY_LINK_LEN,
				},
			},
		};

		/* An unregistered VF gets the link state on registration */
		if (!test_bit(i, &td->vf_active))
			continue;

		memcpy(msg.data.p, p, sizeof(p));
		ret = tc9564_dwmac_mbox_send_wait_msg(td, &msg,
						      TC9564_MBOX_MSG_VF0 + i,
						      100 * USEC_PER_MSEC);
		if (ret)
			dev_dbg(td->dev, "failed to send the link to VF%d: %d\n",
				i, ret);
	}
}

static void tc9564_dwmac_work(struct work_struct *work)
{
	struct tc9564_data *td = container_of(work, struct tc9564_data, work);
	unsigned long events = xchg(&td->events, 0);

	if (events & BIT(TC9564_PF_EVENT_LINK))
		tc9564_dwmac_send_vfs_link(td);
}

/* NETDEV_CHANGE is sent by the link watch on the PF carrier changes */
static int tc9564_dwmac_netdev_event(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct tc9564_data *td = container_of(nb, struct tc9564_data,
					      netdev_nb);
	struct net_device *ndev = netdev_notifier_info_to_dev(ptr);

	if (event == NETDEV_CHANGE && ndev == dev_get_drvdata(td->dev))
		tc9564_dwmac_notify_vfs_link(td,
					     GENMASK(TC9564_NUM_VFS - 1, 0));

	return NOTIFY_DONE;
}

static int tc9564_probe_config_dt(struct tc9564_data *td)
{
	struct platform_device *pdev = to_platform_device(td->dev);
	struct device_node *np = td->dev->of_node;
	struct plat_stmmacenet_data *plat;
	phy_interface_t phy_interface;
	struct device *dev = td->dev;
	int ret;

	ret = device_get_phy_mode(dev);
	if (ret < 0)
		return -ENODEV;
	phy_interface = ret;

	/* The platform structure is allocated with devm_kzalloc() */
	plat = devm_stmmac_probe_config_dt(pdev, td->res.mac);
	if (IS_ERR(plat))
		return PTR_ERR(plat);

	/*
	 * Core driver cannot deduce or validate fifo size because the bits
	 * that provide FIFO size only worth in powers of two.
	 */
	if (plat->rx_fifo_size == 0 || plat->tx_fifo_size == 0)
		return dev_err_probe(dev, -EINVAL, "fifo size is not set\n");
	if (plat->rx_fifo_size > TC9564_RX_FIFO_SIZE ||
	    plat->tx_fifo_size > TC9564_TX_FIFO_SIZE)
		return dev_err_probe(dev, -EINVAL, "fifo size too big (%u/%u)\n",
				     plat->rx_fifo_size, plat->tx_fifo_size);
	if (plat->rx_fifo_size <= TC9564_MCBC_RXQ_RSVD)
		return dev_err_probe(dev, -EINVAL, "rx fifo size too small (%u)\n",
				     plat->rx_fifo_size);
	/* Leave room for the broadcast/multicast MTL RX queue */
	plat->rx_fifo_size -= TC9564_MCBC_RXQ_RSVD;

	/*
	 * toshiba,tc9564-xgmac is *not* compatible with snps,dwxgmac because
	 * generic drivers cannot possibly work on TC9564 (without clocks
	 * reading registers wedges the bus). However, without snps,dwxgmac,
	 * devm_stmmac_probe_config_dt(), can't figure of the core type and
	 * won't parse a couple of extra properties. Let's handle that here!
	 */
	plat->core_type = DWMAC_CORE_XGMAC;
	plat->pmt = true;
	if (of_property_read_bool(np, "snps,tso"))
		plat->flags |= STMMAC_FLAG_TSO_EN;
	of_property_read_u32(np, "snps,multicast-filter-bins",
			     &plat->multicast_filter_bins);
	of_property_read_u32(np, "snps,perfect-filter-entries",
			     &plat->unicast_filter_entries);

	plat->phy_interface = phy_interface;

	/*
	 * Set a few additional flags and settings that are always needed for
	 * TC9564.
	 */
	plat->default_an_inband = true;
	plat->host_dma_width = 36;
	plat->flags |= STMMAC_FLAG_MULTI_MSI_EN;
	/* The VFs program the shared MAC through the mbox at any time, so
	 * do not allow the PHY to stop the receive clock in LPI.
	 */
	plat->flags |= STMMAC_FLAG_RX_CLK_RUNS_IN_LPI;
	for (int i = 4; i < plat->tx_queues_to_use; i++) {
		plat->tx_queues_cfg[i].coe_unsupported = true;
		plat->tx_queues_cfg[i].tbs_en = 1;
	}


	plat->fix_mac_speed = tc9564_fix_mac_speed;
	plat->suspend = tc9564_dwmac_suspend;
	plat->resume = tc9564_dwmac_resume;
	plat->mac_setup = tc9564_mac_setup;
	plat->fix_soc_reset = tc9564_dwmac_fix_soc_reset;
	plat->pcs_init = tc9564_pcs_init;
	plat->select_pcs = tc9564_select_pcs;

	plat->bsp_priv = td;

	td->plat = plat;

	return 0;
}

/* Look up resets, and ensure they're initially all asserted */
static int tc9564_reset_init(struct tc9564_data *td)
{
	u32 reset_count = ARRAY_SIZE(td->resets);
	int ret;
	u32 i;

	for (i = 0; i < reset_count; i++)
		td->resets[i].id = tc9564_reset_names[i];

	ret = devm_reset_control_bulk_get_exclusive(td->dev, reset_count,
						    td->resets);
	if (ret)
		return ret;

	return reset_control_bulk_assert(reset_count, td->resets);
}

static int tc9564_clock_init(struct tc9564_data *td)
{
	struct device *dev = td->dev;
	int ret;

	ret = devm_clk_bulk_get_all(dev, &td->clocks);
	if (ret < 0)
		return ret;
	td->clock_count = ret;

	return 0;
}

static int tc9564_dwmac_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct tc9564_data *td;
	struct device_node *np;
	struct regmap *regmap;
	u32 val, max_chan;
	int ret;

	td = devm_kzalloc(dev, sizeof(*td), GFP_KERNEL);
	if (!td)
		return -ENOMEM;

	td->dev = dev;
	np = dev_of_node(dev);

	ret = devm_mutex_init(dev, &td->mbox_lock);
	if (ret)
		return ret;

	spin_lock_init(&td->ind_acc_lock);
	INIT_WORK(&td->work, tc9564_dwmac_work);

	regmap = syscon_regmap_lookup_by_phandle(np, "toshiba,br-syscon");
	if (IS_ERR(regmap))
		return dev_err_probe(dev, PTR_ERR(regmap),
				     "failed to get br regmap\n");
	td->br_regmap = regmap;

	ret = regmap_read(td->br_regmap, REG_RSC_MNG_ID_ADDR, &val);
	if (ret)
		return dev_err_probe(dev, ret, "failed to read RSC_ID reg\n");

	if (FIELD_GET(RSC_MNG_VF_FN_MASK, val) ||
	    FIELD_GET(RSC_MNG_FN_TYPE_MASK, val))
		return -EINVAL;

	td->id = FIELD_GET(RSC_MNG_PF_FN_MASK, val);
	if (td->id > TC9564_PF_MAX_ID)
		return -EINVAL;

	regmap = syscon_regmap_lookup_by_phandle_args(np,
						      "toshiba,config-syscon",
						      1, &td->emac_ctl_offset);
	if (IS_ERR(regmap))
		return dev_err_probe(dev, PTR_ERR(regmap),
				     "failed to get config regmap\n");
	td->config_regmap = regmap;

	regmap = syscon_regmap_lookup_by_phandle_args(np,
						      "toshiba,sram-syscon",
						      1, &td->sram_offset);
	if (IS_ERR(regmap))
		return dev_err_probe(dev, PTR_ERR(regmap),
				     "failed to get sram regmap\n");
	td->sram_regmap = regmap;
	BUILD_BUG_ON(TC9564_MBOX_ACK_SIZE % sizeof(u32));
	BUILD_BUG_ON(TC9564_MBOX_DATA_SIZE % sizeof(u32));

	ret = tc9564_reset_init(td);
	if (ret)
		return dev_err_probe(dev, ret, "failed to initialize resets\n");

	ret = tc9564_clock_init(td);
	if (ret)
		return dev_err_probe(dev, ret, "failed to initialize clocks\n");

	ret = tc9564_probe_config_dt(td);
	if (ret)
		return ret;

	ret = stmmac_get_platform_resources(pdev, &td->res);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to initialize stmmac resources\n");

	td->mbox_irq = platform_get_irq_byname_optional(pdev, "mbox");
	if (td->mbox_irq == -EPROBE_DEFER)
		return -EPROBE_DEFER;
	if (td->mbox_irq < 0)
		dev_info(dev, "mbox IRQ not found\n");

	max_chan = max(td->plat->tx_queues_to_use, td->plat->rx_queues_to_use);
	if (max_chan + TC9564_MAX_ID_VF > RSC_MNG_MAX_DMA_CHAN)
		return dev_err_probe(dev, -EINVAL,
				     "too many DMA channels: %u\n", max_chan);

	tc9564_mac_enable(td);
	tc9564_rsc_mng_init(td, max_chan);

	ret = stmmac_dvr_probe(dev, td->plat, &td->res);
	if (ret) {
		ret = dev_err_probe(dev, ret, "failed stmmac probe\n");
		goto err_disable_mac;
	}

	td->netdev_nb.notifier_call = tc9564_dwmac_netdev_event;
	ret = register_netdevice_notifier_dev_net(dev_get_drvdata(dev),
						  &td->netdev_nb,
						  &td->netdev_nn);
	if (ret) {
		dev_err_probe(dev, ret, "failed to register netdev notifier\n");
		goto err_dvr_remove;
	}

	if (td->mbox_irq > 0) {
		ret = request_threaded_irq(td->mbox_irq, NULL,
					   tc9564_dwmac_mbox_irq_thread,
					   IRQF_ONESHOT, dev_name(dev), td);
		if (ret) {
			dev_err_probe(dev, ret, "failed to request mbox irq\n");
			goto err_unregister_notifier;
		}
	}

	return 0;

err_unregister_notifier:
	unregister_netdevice_notifier_dev_net(dev_get_drvdata(dev),
					      &td->netdev_nb, &td->netdev_nn);
	cancel_work_sync(&td->work);
err_dvr_remove:
	stmmac_dvr_remove(dev);
err_disable_mac:
	tc9564_mac_disable(td);

	return ret;
}

static void tc9564_dwmac_remove(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev = dev_get_drvdata(dev);
	struct stmmac_priv *priv = netdev_priv(ndev);
	struct tc9564_data *td = priv->plat->bsp_priv;

	/* Stop the VFs before stopping the shared eMAC clocks */
	tc9564_dwmac_notify_vfs_down(td);
	if (td->mbox_irq > 0)
		free_irq(td->mbox_irq, td);
	unregister_netdevice_notifier_dev_net(ndev, &td->netdev_nb,
					      &td->netdev_nn);
	cancel_work_sync(&td->work);
	stmmac_dvr_remove(dev);
	tc9564_mac_disable(td);
}

static int tc9564_dwmac_pm_suspend(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	struct stmmac_priv *priv = netdev_priv(ndev);

	/* Stop the VFs before stopping the shared eMAC */
	tc9564_dwmac_notify_vfs_down(priv->plat->bsp_priv);

	return stmmac_suspend(dev);
}

static int tc9564_dwmac_pm_resume(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	struct stmmac_priv *priv = netdev_priv(ndev);
	int ret;

	ret = stmmac_resume(dev);
	if (ret)
		return ret;

	/* stmmac_resume() reinitializes the shared eMAC only if the PF netdev
	 * is running, otherwise the VFs are restarted by tc9564_dwmac_open().
	 */
	if (netif_running(ndev))
		tc9564_dwmac_notify_vfs_ready(priv->plat->bsp_priv);

	return 0;
}

static DEFINE_SIMPLE_DEV_PM_OPS(tc9564_dwmac_pm_ops, tc9564_dwmac_pm_suspend,
				tc9564_dwmac_pm_resume);

static const struct of_device_id tc9564_dwmac_ids[] = {
	{ .compatible = "toshiba,tc9564-xgmac", },
	{ },
};
MODULE_DEVICE_TABLE(of, tc9564_dwmac_ids);

static struct platform_driver tc9564_dwmac_driver = {
	.probe			= tc9564_dwmac_probe,
	.remove			= tc9564_dwmac_remove,
	.driver = {
		.name		= DRIVER_NAME,
		.of_match_table	= tc9564_dwmac_ids,
		.pm		= pm_sleep_ptr(&tc9564_dwmac_pm_ops),
		.owner		= THIS_MODULE,
	},
};
module_platform_driver(tc9564_dwmac_driver);

MODULE_DESCRIPTION("Toshiba TC9564 PCIe Ethernet Network Driver");
MODULE_LICENSE("GPL");
