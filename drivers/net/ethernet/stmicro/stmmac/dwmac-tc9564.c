// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (C) 2026 by RISCstar Solutions Corporation.  All rights reserved.
 *
 * Derived from code having the following copyrights:
 * Copyright (C) 2011-2012  Vayavya Labs Pvt Ltd
 * Copyright (C) 2025 Toshiba Electronic Devices & Storage Corporation
 */

#include <linux/bitops.h>
#include <linux/debugfs.h> /* REMOVE */
#include <linux/interrupt.h>
#include <linux/iopoll.h>
#include <linux/irqdomain.h>
#include <linux/irqchip/chained_irq.h>
#include <linux/mfd/syscon.h>
#include <linux/pcs/pcs-xpcs-regmap.h>
#include <linux/pcs/pcs-xpcs.h>
#include <linux/phy.h>
#include <linux/regmap.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/stmmac.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/units.h>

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
 * @desc:		DMA descriptor data used by mac_device_info
 * @dma:		DMA operations data used by mac_device_info
 */
struct tc9564_data {
	struct device *dev;
	void __iomem *ioaddr;
	struct plat_stmmacenet_data *plat;
	struct reset_control_bulk_data resets[ARRAY_SIZE(tc9564_reset_names)];
	struct clk_bulk_data *clocks;
	u32 clock_count;

	int id;
	u32 dbg_off;

	struct regmap *br_regmap;
	struct regmap *sram_regmap;
	u32 sram_offset;
	struct regmap *config_regmap;
	u32 emac_ctl_offset;

	int mbox_irq;

	/* This field is data passed to stmmac_dvr_probe() */
	struct stmmac_resources res;

	/* These two fields are used by the mac_device_info structure */
	struct stmmac_desc_ops desc;
	struct stmmac_dma_ops dma;
	struct stmmac_ops mac;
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

/* Override method for dwxgmac210_desc_ops->set_sec_addr */
static void tc9564_desc_set_sec_addr(struct dma_desc *p, dma_addr_t addr,
				     bool is_valid)
{
	u64 translated = addr + TC9564_SLV00_SRC_ADDR;

	p->des2 = cpu_to_le32(lower_32_bits(translated));
	p->des3 = cpu_to_le32(upper_32_bits(translated));
}

/*
 * Use mac_setup to apply the override methods above.
 *
 * The memory for the modified ops structures is pre-allocated as part of
 * struct tc9564_data.
 */
#define TC9564_BC_ADDR_SLOT		6
static void tc9564_set_filter(struct mac_device_info *hw, struct net_device *dev,
			      struct netdev_hw_addr_list *uc,
			      struct netdev_hw_addr_list *mc)
{
	static const u8 baddr[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	struct stmmac_priv *priv = netdev_priv(dev);
	u32 chan = priv->plat->rx_queues_cfg[0].chan;
	void __iomem *ioaddr = hw->pcsr;
	u32 bmask = BIT(0);
	int i, ret;

	tc9564_enable_da_map(ioaddr);

	/* Leave the slots reserved for VF MAC filters untouched */
	__dwxgmac2_set_filter(hw, dev, uc, mc, TC9564_MBOX_MSG_VF0);

	/* PF unicast filters use the same DMA channel as the legacy queue */
	for (i = 0; i < TC9564_MBOX_MSG_VF0; i++) {
		ret = tc9564_ind_acc_write(ioaddr, i, BIT(chan));
		if (ret)
			netdev_warn(dev, "failed to set XDCS: %d\n", ret);
	}

	/* Duplicate broadcast traffic to the PF and all the VFs */
	for (i = 0; i < TC9564_MAX_ID_VF; i++)
		bmask |= BIT(TC9564_VF0_CHAN + i);

	stmmac_set_umac_addr(priv, hw, baddr, TC9564_BC_ADDR_SLOT);

	ret = tc9564_ind_acc_write(ioaddr, TC9564_BC_ADDR_SLOT, bmask);
	if (ret)
		netdev_warn(dev, "failed to set broadcast XDCS: %d\n", ret);
}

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
	td->mac.set_filter = tc9564_set_filter;
	mac->mac = &td->mac;

	return 0;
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

static int tc9564_dwmac_suspend(struct device *dev, void *bsp_priv)
{
	struct tc9564_data *td = bsp_priv;

	/* Device IRQs are suspended only in the noirq phase: make sure the
	 * mbox IRQ thread is not running and can not run while the MAC
	 * clocks are disabled. RTNL is not held here so waiting for the
	 * thread, which grabs RTNL, is safe.
	 */
	if (td->mbox_irq > 0)
		disable_irq(td->mbox_irq);
	tc9564_mac_disable(td);

	return 0;
}

static int tc9564_dwmac_resume(struct device *dev, void *bsp_priv)
{
	struct tc9564_data *td = bsp_priv;

	tc9564_mac_enable(td);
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

static int tc9564_dwmac_mbox_get_reply_status(struct tc9564_data *td,
					      enum tc9564_mbox_msg_type src)
{
	int ret, index = tc9564_dwmac_mbox_get_index(td, src);
	u8 reply[TC9564_MBOX_ACK_SIZE] = {};
	u32 offset = td->sram_offset;

	offset += (index + TC9564_MBOX_PF_READ_ACK_MSG_OFF) *
		  sizeof(struct tc9564_mbox_msg);
	ret = regmap_bulk_read(td->sram_regmap, offset, (u32 *)reply,
			       TC9564_MBOX_MSG_LEN(sizeof(reply)));
	if (ret)
		return ret;

	return reply[0];
}

static int tc9564_dwmac_mbox_write(struct tc9564_data *td,
				   struct tc9564_mbox_msg *msg,
				   enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_mbox_get_index(td, src);
	u32 offset = td->sram_offset;

	if (index < 0)
		return index;

	offset += index * sizeof(*msg);
	return regmap_bulk_write(td->sram_regmap, offset, (u32 *)msg,
				 TC9564_MBOX_MSG_LEN(sizeof(*msg)));
}

static int tc9564_dwmac_mbox_set_macaddr(struct tc9564_data *td,
					 enum tc9564_mbox_msg_type src,
					 const u8 *addr)
{
	struct net_device *ndev = dev_get_drvdata(td->dev);
	struct stmmac_priv *priv = netdev_priv(ndev);

	if (src < TC9564_MBOX_MSG_VF0 || src > TC9564_MBOX_MSG_VF2)
		return -EINVAL;

	/* Runs in the mbox IRQ thread. Configure the VF address even if the
	 * PF is not running since the eMAC clocks are enabled for the whole
	 * device lifetime (they are disabled only in the suspend callback,
	 * where the mbox IRQ is disabled). RTNL is required by
	 * phylink_rx_clk_stop_block() and serializes against the MAC reset
	 * run in ndo_open() (and MTU change/XDP setup). The mbox IRQ is never
	 * freed or disabled with RTNL held, so taking it here can not
	 * deadlock.
	 */
	rtnl_lock();
	phylink_rx_clk_stop_block(priv->phylink);
	/* Serialize against ndo_set_rx_mode() */
	netif_addr_lock_bh(ndev);
	stmmac_set_umac_addr(priv, priv->hw, addr, src);
	netif_addr_unlock_bh(ndev);
	phylink_rx_clk_stop_unblock(priv->phylink);
	rtnl_unlock();

	return 0;
}

static int tc9564_dwmac_mbox_read(struct tc9564_data *td,
				  enum tc9564_mbox_msg_type src)
{
	int ret, index = tc9564_dwmac_mbox_get_index(td, src);
	struct tc9564_mbox_msg msg = {};
	u32 offset = td->sram_offset;

	if (index < 0)
		return index;

	offset += (index + TC9564_MBOX_PF_READ_RQ_MSG_OFF) * sizeof(msg);
	ret = regmap_bulk_read(td->sram_regmap, offset, &msg,
			       TC9564_MBOX_MSG_LEN(sizeof(msg)));
	if (ret)
		return ret;

	switch (msg.data.tlv.type) {
	case TC9564_MBOX_OP_VF_GET_LINK_STATUS:
		break;
	case TC9564_MBOX_OP_ADD_MAC_ADDR: {
		u8 addr[ETH_ALEN];

		if (msg.data.tlv.len != TC9564_MBOX_OP_ADD_MAC_ADDR_LEN)
			return -EINVAL;

		ether_addr_copy(addr, msg.data.p);
		ret = tc9564_dwmac_mbox_set_macaddr(td, src, addr);
		if (ret)
			return ret;
		break;
	}
	case TC9564_MBOX_OP_ACK_MSG:
		dev_dbg(td->dev, "received ack\n");
		return 0;
	default:
		return -EOPNOTSUPP;
	}

	/* sending ack */
	msg.ack.tlv.type = TC9564_MBOX_REPLY_ACK;
	msg.data.tlv.type = TC9564_MBOX_OP_ACK_MSG;

	return tc9564_dwmac_mbox_write(td, &msg, src);
}

static int tc9564_dwmac_mbox_send_msg(struct tc9564_data *td,
				      struct tc9564_mbox_msg *msg,
				      enum tc9564_mbox_msg_type src)
{
	int ret = tc9564_dwmac_mbox_write(td, msg, src);
	u32 val;

	if (ret)
		return ret;

	ret = tc9564_dwmac_mbox_trigger_irq(td, src);
	if (ret)
		return ret;

	ret = read_poll_timeout(tc9564_dwmac_mbox_get_reply_status,
				val, val == TC9564_MBOX_REPLY_ACK,
				USEC_PER_MSEC, 100 * USEC_PER_MSEC,
				false, td, src);
	if (ret)
		return ret;

	return tc9564_dwmac_mbox_read(td, src);
}

static irqreturn_t tc9564_dwmac_mbox_irq_thread(int irq, void *data)
{
	struct tc9564_data *td = data;
	enum tc9564_mbox_msg_type src;
	u32 val;

	regmap_read(td->br_regmap, REG_RSC_MNG_INT_ST_ADDR, &val);
	regmap_write(td->br_regmap, REG_RSC_MNG_INT_ST_ADDR,
		     RSC_ST_IRQ_STATUS_MASK);

	if ((val & RSC_ST_IRQ_MCU_MASK) == RSC_ST_IRQ_MCU_MASK) {
		src = TC9564_MBOX_MSG_MCU;
	} else if ((val & RSC_ST_IRQ_VF2_MASK) == RSC_ST_IRQ_VF2_MASK) {
		src = TC9564_MBOX_MSG_VF2;
	} else if ((val & RSC_ST_IRQ_VF1_MASK) == RSC_ST_IRQ_VF1_MASK) {
		src = TC9564_MBOX_MSG_VF1;
	} else if ((val & RSC_ST_IRQ_VF0_MASK) == RSC_ST_IRQ_VF0_MASK) {
		src = TC9564_MBOX_MSG_VF0;
	} else if ((val & RSC_ST_IRQ_PF_MASK) == RSC_ST_IRQ_PF_MASK) {
		if (td->id)
			src = TC9564_MBOX_MSG_PF1;
		else
			src = TC9564_MBOX_MSG_PF0;
	} else {
		return IRQ_NONE;
	}

	if (tc9564_dwmac_mbox_read(td, src))
		dev_dbg(td->dev, "failed to process mbox msg from %d\n", src);

	return IRQ_HANDLED;
}

static int tc9564_dwmac_vf_phy_link(struct tc9564_data *td,
				    enum tc9564_mbox_msg_type src)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_PHY_LINK,
				.len = TC9564_MBOX_MSG_PHY_LINK_SIZE,
			},
		},
	};

	return tc9564_dwmac_mbox_send_msg(td, &msg, src);
}

/* HACK - REMOVE */
static int tc9564_dwmac_vf_link_set(void *data, u64 val)
{
	struct tc9564_data *td = data;

	tc9564_dwmac_vf_phy_link(td, TC9564_MBOX_MSG_VF0);
	tc9564_dwmac_vf_phy_link(td, TC9564_MBOX_MSG_VF1);
	tc9564_dwmac_vf_phy_link(td, TC9564_MBOX_MSG_VF2);

	return 0;
}

static int tc9564_dwmac_vf_link_get(void *data, u64 *val)
{
	return 0;
}

DEFINE_DEBUGFS_ATTRIBUTE(fops_vf_link, tc9564_dwmac_vf_link_get,
			 tc9564_dwmac_vf_link_set, "%llu\n");

#define TC9564_XGMAC_EXT_REG		0x140

static int tc9564_regs_show(struct seq_file *s, void *unused)
{
	struct tc9564_data *td = s->private;
	void __iomem *emac = td->res.addr;
	u32 val, rsc_id, rsc_ctrl, rsc_int_ctrl, rsc_int_st;
	int i, ret;

	for (i = 0; i < 8; i++) {
		u32 hi = readl(emac + XGMAC_ADDRx_HIGH(i));
		u32 lo = readl(emac + XGMAC_ADDRx_LOW(i));

		seq_printf(s, "ADDR%d_HIGH: 0x%08x AE=%u DCS=%u\n", i, hi,
			   !!(hi & XGMAC_AE),
			   (u32)FIELD_GET(XGMAC_DCS, hi));
		seq_printf(s, "ADDR%d_LOW : 0x%08x\n", i, lo);
	}

	val = readl(emac + XGMAC_RXQ_CTRL0);
	seq_printf(s, "RXQ_CTRL0 : 0x%08x", val);
	for (i = 0; i < 7; i++)
		seq_printf(s, " RXQEN[%d]=%u", i,
			   (val >> XGMAC_RXQEN_SHIFT(i)) & 0x3);
	seq_putc(s, '\n');

	seq_printf(s, "RXQ_CTRL1 : 0x%08x\n", readl(emac + XGMAC_RXQ_CTRL1));
	seq_printf(s, "RXQ_CTRL2 : 0x%08x\n", readl(emac + XGMAC_RXQ_CTRL2));
	seq_printf(s, "RXQ_CTRL3 : 0x%08x\n", readl(emac + XGMAC_RXQ_CTRL3));

	val = readl(emac + XGMAC_PACKET_FILTER);
	seq_printf(s, "PKT_FILTER: 0x%08x PR=%u HMC=%u PM=%u PCF=%u HPF=%u VTFE=%u IPFE=%u RA=%u\n",
		   val, !!(val & XGMAC_FILTER_PR), !!(val & XGMAC_FILTER_HMC),
		   !!(val & XGMAC_FILTER_PM), !!(val & XGMAC_FILTER_PCF),
		   !!(val & XGMAC_FILTER_HPF), !!(val & XGMAC_FILTER_VTFE),
		   !!(val & XGMAC_FILTER_IPFE), !!(val & XGMAC_FILTER_RA));

	val = readl(emac + TC9564_XGMAC_EXT_REG);
	seq_printf(s, "EXT(0x140): 0x%08x DDS=%u\n", val, !!(val & BIT(7)));

	val = readl(emac + XGMAC_DMA_CH_RX_CONTROL(4));
	seq_printf(s, "DMA_CH4_RXCTRL   : 0x%08x RXST=%u\n", val,
		   !!(val & XGMAC_RXST));
	seq_printf(s, "DMA_CH4_RXTAIL   : 0x%08x\n",
		   readl(emac + XGMAC_DMA_CH_RxDESC_TAIL_LPTR(4)));
	seq_printf(s, "DMA_CH4_RXRINGLEN: 0x%08x\n",
		   readl(emac + XGMAC_DMA_CH_RxDESC_RING_LEN(4)));
	seq_printf(s, "DMA_CH4_INT_EN   : 0x%08x\n",
		   readl(emac + XGMAC_DMA_CH_INT_EN(4)));
	seq_printf(s, "DMA_CH4_STATUS   : 0x%08x\n",
		   readl(emac + XGMAC_DMA_CH_STATUS(4)));

	ret = regmap_read(td->br_regmap, REG_RSC_MNG_ID_ADDR, &rsc_id);
	if (ret)
		goto out_rsc;
	ret = regmap_read(td->br_regmap, REG_RSC_MNG_CTRL_ADDR, &rsc_ctrl);
	if (ret)
		goto out_rsc;
	ret = regmap_read(td->br_regmap, REG_RSC_MNG_INT_CTRL_ADDR,
			  &rsc_int_ctrl);
	if (ret)
		goto out_rsc;
	ret = regmap_read(td->br_regmap, REG_RSC_MNG_INT_ST_ADDR, &rsc_int_st);
	if (ret)
		goto out_rsc;

	seq_printf(s, "RSC_ID     : 0x%08x type=%u pf=%u vf=%u\n", rsc_id,
		   !!(rsc_id & RSC_MNG_FN_TYPE_MASK),
		   (u32)FIELD_GET(RSC_MNG_PF_FN_MASK, rsc_id),
		   (u32)FIELD_GET(RSC_MNG_VF_FN_MASK, rsc_id));
	seq_printf(s, "RSC_CTRL   : 0x%08x", rsc_ctrl);
	for (i = 0; i < 7; i++)
		seq_printf(s, " CH[%d]=%u", i, (rsc_ctrl >> (i << 2)) & 0xf);
	seq_putc(s, '\n');
	seq_printf(s, "RSC_INT_CTL: 0x%08x\n", rsc_int_ctrl);
	seq_printf(s, "RSC_INT_ST : 0x%08x\n", rsc_int_st);

	return 0;

out_rsc:
	seq_printf(s, "RSC regs   : error %d\n", ret);

	return 0;
}

static int tc9564_regs_open(struct inode *inode, struct file *file)
{
	return single_open(file, tc9564_regs_show, inode->i_private);
}

static const struct file_operations tc9564_regs_fops = {
	.owner		= THIS_MODULE,
	.open		= tc9564_regs_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int tc9564_peek_get(void *data, u64 *val)
{
	struct tc9564_data *td = data;

	*val = readl(td->res.addr + td->dbg_off);

	return 0;
}

static int tc9564_peek_set(void *data, u64 val)
{
	struct tc9564_data *td = data;

	if ((val & 0x3) || val >= 0x10000)
		return -EINVAL;

	td->dbg_off = val;

	return 0;
}

DEFINE_DEBUGFS_ATTRIBUTE(fops_peek, tc9564_peek_get, tc9564_peek_set,
			 "0x%08llx\n");

static ssize_t tc9564_poke_write(struct file *file, const char __user *ubuf,
				 size_t count, loff_t *ppos)
{
	struct tc9564_data *td = file->private_data;
	char buf[64];
	u32 off, val;

	if (*ppos != 0 || count >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;

	buf[count] = '\0';

	if (sscanf(buf, "%x %x", &off, &val) != 2)
		return -EINVAL;

	if ((off & 0x3) || off >= 0x10000)
		return -EINVAL;

	writel(val, td->res.addr + off);
	*ppos += count;

	return count;
}

static const struct file_operations tc9564_poke_fops = {
	.owner		= THIS_MODULE,
	.open		= simple_open,
	.write		= tc9564_poke_write,
	.llseek		= noop_llseek,
};

static void tc9564_dwmac_alloc_debugfs(struct tc9564_data *td)
{
	char name[32];
	struct dentry *dir;

	snprintf(name, sizeof(name), "tc9564-pf%d", td->id);
	debugfs_lookup_and_remove(name, NULL);

	dir = debugfs_create_dir(name, NULL);
	if (IS_ERR_OR_NULL(dir))
		return;

	debugfs_create_file_unsafe("link", 0600, dir, td, &fops_vf_link);
	debugfs_create_file("regs", 0444, dir, td, &tc9564_regs_fops);
	debugfs_create_file("peek", 0600, dir, td, &fops_peek);
	debugfs_create_file("poke", 0600, dir, td, &tc9564_poke_fops);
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
	for (int i = 4; i < plat->tx_queues_to_use; i++) {
		plat->tx_queues_cfg[i].coe_unsupported = true;
		plat->tx_queues_cfg[i].tbs_en = 1;
	}


	plat->fix_mac_speed = tc9564_fix_mac_speed;
	plat->suspend = tc9564_dwmac_suspend;
	plat->resume = tc9564_dwmac_resume;
	plat->mac_setup = tc9564_mac_setup;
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
	int i, ret;

	td = devm_kzalloc(dev, sizeof(*td), GFP_KERNEL);
	if (!td)
		return -ENOMEM;

	td->dev = dev;
	np = dev_of_node(dev);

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

	/* The mbox IRQ is owned by the glue driver and requested for the
	 * whole device lifetime since the IRQ thread needs to grab RTNL and
	 * the stmmac core frees its IRQs with RTNL held (ndo_stop, MTU
	 * change, XDP).
	 */
	td->mbox_irq = platform_get_irq_byname_optional(pdev, "mbox");
	if (td->mbox_irq == -EPROBE_DEFER)
		return -EPROBE_DEFER;
	if (td->mbox_irq < 0)
		dev_info(dev, "mbox IRQ not found\n");

	tc9564_mac_enable(td);

	max_chan = max(td->plat->tx_queues_to_use, td->plat->rx_queues_to_use);
	for (i = 0; i < max_chan + TC9564_MAX_ID_VF; i++) {
		val = i >= max_chan ? i + 1 - max_chan : 0;
		regmap_update_bits(td->br_regmap, REG_RSC_MNG_CTRL_ADDR,
				   RSC_MNG_DMA_CHAN_MASK(i),
				   field_prep(RSC_MNG_DMA_CHAN_MASK(i), val));
	}

	ret = stmmac_dvr_probe(dev, td->plat, &td->res);
	if (ret) {
		ret = dev_err_probe(dev, ret, "failed stmmac probe\n");
		goto err_disable_mac;
	}

	if (td->mbox_irq > 0) {
		ret = request_threaded_irq(td->mbox_irq, NULL,
					   tc9564_dwmac_mbox_irq_thread,
					   IRQF_ONESHOT, dev_name(dev), td);
		if (ret) {
			dev_err_probe(dev, ret, "failed to request mbox irq\n");
			goto err_dvr_remove;
		}
	}

	/* HACK - REMOVE */
	tc9564_dwmac_alloc_debugfs(td);

	return 0;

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

	/* Free the mbox IRQ before tearing down the netdev/phylink. RTNL
	 * is not held here so the IRQ thread can complete.
	 */
	if (td->mbox_irq > 0)
		free_irq(td->mbox_irq, td);
	stmmac_dvr_remove(dev);
	tc9564_mac_disable(td);
}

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
		.pm		= &stmmac_simple_pm_ops,
		.owner		= THIS_MODULE,
	},
};
module_platform_driver(tc9564_dwmac_driver);

MODULE_DESCRIPTION("Toshiba TC9564 PCIe Ethernet Network Driver");
MODULE_LICENSE("GPL");
