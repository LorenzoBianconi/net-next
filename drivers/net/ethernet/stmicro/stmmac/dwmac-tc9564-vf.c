// SPDX-License-Identifier: GPL-2.0
//Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

#include <linux/interrupt.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/pci.h>
#include <linux/pm_runtime.h>
#include <linux/rtnetlink.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <soc/toshiba/tc9564-dwmac.h>

#include "dwmac-tc9564-mbox.h"
#include "dwmac-tc9564.h"
#include "dwxgmac2.h"
#include "stmmac.h"

/* MSIGEN Registers */
#define TC9564_MSI_BASE					0xf000
#define TC9564_MSI_PF1_OFFSET				0x0100

#define TC9564_MSI_OUT_EN_ADDR(_p, _v)			\
	(TC9564_MSI_BASE +				\
	 TC9564_MSI_PF1_OFFSET + ((_v) * 0x0100) +	\
	 ((_p) * 0x300))
#define TC9564_MSI_INT_TX(_n)				BIT(3 + (_n))
#define TC9564_MSI_INT_RX(_n)				BIT(11 + (_n))
#define TC9564_MSI_INT_MBOX_MASK			BIT(21)

#define TC9564_MSI_MASK_SET_OFFSET			0x0008
#define TC9564_MSI_MASK_CLR_OFFSET			0x000c

#define TC9564_MSI_VECT_SET(_n)				(0x0020 + ((_n) << 2))
#define TC9564_MSI_NUM_VECT				8

#define TC9564_MAC_BASE(_n)				\
	((_n) ? 0x48000 : 0x40000)

enum {
	TC9564_VF_EVENT_PF_DOWN,
	TC9564_VF_EVENT_PF_READY,
	TC9564_VF_EVENT_SYNC_MC,
	TC9564_VF_EVENT_LINK,
};

enum {
	TC9564_VF_STATE_SUSPENDED,	/* the VF device is suspended */
	TC9564_VF_STATE_UP,		/* the VF DMA channel is running */
};

#define TC9564_VF_MAX_MC	16

struct tc9564_vf {
	struct device *dev;

	void __iomem *br_io;
	void __iomem *sram_io;
	void __iomem *sfr_io;

	int id;
	int pf_id;
	u32 chan;

	/* Serialize the mailbox requests sent by the VF */
	struct mutex mbox_lock;

	struct work_struct work;
	unsigned long events;

	/* Serialize the state updates with the VF datapath start/stop. The PF
	 * sends TC9564_MBOX_OP_PF_DOWN holding RTNL (e.g. from ndo_open) and
	 * waits for the ack, so the PF_DOWN processing must not take RTNL.
	 * Lock order: RTNL, then lock.
	 */
	struct mutex lock;
	unsigned long state;	/* TC9564_VF_STATE_* bits */

	/* PF link state, TC9564_MBOX_OP_PHY_LINK payload set in hard IRQ */
	spinlock_t link_lock;
	u8 link[TC9564_MBOX_OP_PHY_LINK_LEN];

	struct stmmac_desc_ops desc;
	struct stmmac_dma_ops dma;
	struct stmmac_ops mac;
	struct net_device_ops ndev_ops;
	struct ethtool_ops ethtool_ops;
};

static int tc9564_dwmac_vf_mbox_get_index(struct tc9564_vf *hw,
					  enum tc9564_mbox_msg_type src)
{
	static const int pf_vf_mbox_map[][3] = {
		{ 19, 21, 23 }, /* MCU <-> VF0x */
		{  5,  7,  9 }, /* PF0 <-> VF0x */
		{ 25, 27, 29 }, /* MCU <-> VF1x */
		{ 13, 15, 17 }, /* PF1 <-> VF1x */
	};

	if (src == TC9564_MBOX_MSG_MCU && hw->pf_id == 1)
		return pf_vf_mbox_map[2][hw->id - 1];

	return pf_vf_mbox_map[src + hw->pf_id][hw->id - 1];
}

static int tc9564_dwmac_vf_trigger_irq(struct tc9564_vf *hw,
				       enum tc9564_mbox_msg_type src)
{
	u32 val = readl(hw->br_io + REG_RSC_MNG_INT_CTRL_ADDR);

	switch (src) {
		case TC9564_MBOX_MSG_MCU:
			val |= RSC_MCU_IRQ_MASK;
			break;
		case TC9564_MBOX_MSG_PF0:
		case TC9564_MBOX_MSG_PF1:
			val |= RSC_PF_IRQ_MASK;
			break;
		default:
			return -EINVAL;
	}

	writel(val, hw->br_io + REG_RSC_MNG_INT_CTRL_ADDR);

	return 0;
}

static u8 tc9564_dwmac_vf_mbox_get_reply(struct tc9564_vf *hw,
					 struct tc9564_mbox_msg *msg,
					 int index)
{
	void __iomem *addr = hw->sram_io + index * sizeof(*msg);

	/* The peer writes the ack type after the reply payload, so read
	 * the payload after the ack type. memcpy_fromio() does not
	 * guarantee the ordering of the accesses.
	 */
	memcpy_fromio(&msg->ack.tlv.type, addr, sizeof(msg->ack.tlv.type));
	if (msg->ack.tlv.type) {
		rmb();
		memcpy_fromio(&msg->ack.d[sizeof(msg->ack.tlv.type)],
			      addr + sizeof(msg->ack.tlv.type),
			      sizeof(msg->ack) - sizeof(msg->ack.tlv.type));
	}

	return msg->ack.tlv.type;
}

static int tc9564_dwmac_vf_mbox_write(struct tc9564_vf *hw,
				      struct tc9564_mbox_msg *msg,
				      enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	void __iomem *addr = hw->sram_io;

	/* The ack field carries the reply to the peer requests, so do not
	 * overwrite it sending a request.
	 */
	addr += (index + TC9564_MBOX_VF_SEND_RQ_MSG_OFF) * sizeof(*msg) +
		sizeof(msg->ack);
	memcpy_toio(addr, &msg->data, sizeof(msg->data));

	return 0;
}

static int tc9564_dwmac_vf_mbox_write_ack(struct tc9564_vf *hw,
					  struct tc9564_mbox_msg *msg,
					  enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	void __iomem *addr = hw->sram_io;

	/* The peer polls the ack type, so write it after the reply payload.
	 * memcpy_toio() does not guarantee the ordering of the accesses.
	 */
	addr += (index + TC9564_MBOX_VF_SEND_RQ_MSG_OFF) * sizeof(*msg);
	memcpy_toio(addr + sizeof(msg->ack.tlv.type),
		    &msg->ack.d[sizeof(msg->ack.tlv.type)],
		    sizeof(msg->ack) - sizeof(msg->ack.tlv.type));
	wmb();
	memcpy_toio(addr, &msg->ack.tlv.type, sizeof(msg->ack.tlv.type));

	return 0;
}

static int tc9564_dwmac_vf_mbox_read(struct tc9564_vf *hw,
				     enum tc9564_mbox_msg_type src)
{
	int err = 0, ret, index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	void __iomem *addr = hw->sram_io;
	struct tc9564_mbox_msg msg = {};

	addr += index * sizeof(msg);
	memcpy_fromio(&msg, addr, sizeof(msg));

	memset(&msg.ack, 0, sizeof(msg.ack));
	switch (msg.data.tlv.type) {
	case TC9564_MBOX_OP_PHY_LINK:
		if (msg.data.tlv.len != TC9564_MBOX_OP_PHY_LINK_LEN) {
			err = -EINVAL;
			break;
		}

		scoped_guard(spinlock, &hw->link_lock)
			memcpy(hw->link, msg.data.p, sizeof(hw->link));
		set_bit(TC9564_VF_EVENT_LINK, &hw->events);
		schedule_work(&hw->work);
		break;
	case TC9564_MBOX_OP_PF_DOWN:
		/* Set PF_DOWN and drop the events not processed yet, that are
		 * stale now, in a single atomic update. The multicast list is
		 * synced again on the next registration.
		 */
		xchg(&hw->events, BIT(TC9564_VF_EVENT_PF_DOWN));
		schedule_work(&hw->work);
		/* The work acks once the VF is quiesced */
		return 0;
	case TC9564_MBOX_OP_PF_READY:
		set_bit(TC9564_VF_EVENT_PF_READY, &hw->events);
		schedule_work(&hw->work);
		break;
	case TC9564_MBOX_OP_ACK_MSG:
		dev_dbg(hw->dev, "received ack\n");
		return 0;
	default:
		err = -EOPNOTSUPP;
		break;
	}

	/* Reply even to the rejected requests, so the peer does not wait
	 * for the mbox timeout.
	 */
	msg.ack.tlv.type = err ? TC9564_MBOX_REPLY_NACK : TC9564_MBOX_REPLY_ACK;
	ret = tc9564_dwmac_vf_mbox_write_ack(hw, &msg, src);

	return err ?: ret;
}

static void tc9564_dwmac_vf_mbox_reply(struct tc9564_vf *hw, u8 type)
{
	struct tc9564_mbox_msg msg = {
		.ack = {
			.tlv = {
				.type = type,
			},
		},
	};

	tc9564_dwmac_vf_mbox_write_ack(hw, &msg, hw->pf_id + 1);
}

static int tc9564_dwmac_vf_mbox_send_msg(struct tc9564_vf *hw,
					 struct tc9564_mbox_msg *msg,
					 enum tc9564_mbox_msg_type src)
{
	int ret, index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	u32 val;

	guard(mutex)(&hw->mbox_lock);

	/* Clear the stale ack so the reply to a previous request is not
	 * consumed. The clear is ordered before the peer interrupt by the
	 * writel() in tc9564_dwmac_vf_trigger_irq().
	 */
	memset_io(hw->sram_io + index * sizeof(*msg), 0, sizeof(msg->ack));
	ret = tc9564_dwmac_vf_mbox_write(hw, msg, src);
	if (ret)
		return ret;

	ret = tc9564_dwmac_vf_trigger_irq(hw, src);
	if (ret)
		return ret;

	/* The peer reply is carried by the ack field */
	ret = read_poll_timeout(tc9564_dwmac_vf_mbox_get_reply, val, val,
				USEC_PER_MSEC, 100 * USEC_PER_MSEC,
				false, hw, msg, index);
	if (ret) /* no reply from the peer */
		return ret;

	return val == TC9564_MBOX_REPLY_ACK ? 0 : -EIO;
}

static irqreturn_t tc9564_dwmac_vf_mbox_irq_handler(int irq, void *data)
{
	enum tc9564_mbox_msg_type src;
	irqreturn_t ret = IRQ_HANDLED;
	struct tc9564_vf *hw = data;
	void __iomem *msi_addr;
	u32 val;

	val = readl(hw->br_io + REG_RSC_MNG_INT_ST_ADDR);
	writel(RSC_ST_IRQ_STATUS_MASK, hw->br_io + REG_RSC_MNG_INT_ST_ADDR);

	if ((val & RSC_ST_IRQ_MCU_MASK) == RSC_ST_IRQ_MCU_MASK) {
		src = TC9564_MBOX_MSG_MCU;
	} else if ((val & RSC_ST_IRQ_PF_MASK) == RSC_ST_IRQ_PF_MASK) {
		if (hw->pf_id)
			src = TC9564_MBOX_MSG_PF1;
		else
			src = TC9564_MBOX_MSG_PF0;
	} else {
		ret = IRQ_NONE;
		goto out;
	}

	if (tc9564_dwmac_vf_mbox_read(hw, src))
		dev_dbg(hw->dev, "failed to process mbox msg from %d\n", src);
out:
	/* Unmask the MSI vector, it is run for every interrupt on the line */
	msi_addr = hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id);
	writel(0x1, msi_addr + TC9564_MSI_MASK_CLR_OFFSET);

	return ret;
}

static int tc9564_dwmac_vf_set_macaddr(struct tc9564_vf *hw, const u8 *addr)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_ADD_MAC_ADDR,
				.len = TC9564_MBOX_OP_ADD_MAC_ADDR_LEN,
			},
		},
	};

	ether_addr_copy(msg.data.p, addr);

	return tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
}

static int tc9564_dwmac_vf_mc_msg(struct tc9564_vf *hw, u8 op, const u8 *addr)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = op,
			},
		},
	};

	if (addr) {
		msg.data.tlv.len = TC9564_MBOX_OP_MC_ADDR_LEN;
		ether_addr_copy(msg.data.p, addr);
	}

	return tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
}

static void tc9564_dwmac_vf_sync_mc(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u8 addrs[TC9564_VF_MAX_MC][ETH_ALEN];
	struct netdev_hw_addr *ha;
	int i, count = 0, ret;

	lockdep_assert_held(&hw->lock);

	if (!test_bit(TC9564_VF_STATE_UP, &hw->state))
		return;

	netif_addr_lock_bh(dev);
	netdev_for_each_mc_addr(ha, dev) {
		if (count == TC9564_VF_MAX_MC) {
			netdev_warn_once(dev,
					 "only %d multicast addresses supported\n",
					 TC9564_VF_MAX_MC);
			break;
		}
		ether_addr_copy(addrs[count++], ha->addr);
	}
	netif_addr_unlock_bh(dev);

	ret = tc9564_dwmac_vf_mc_msg(hw, TC9564_MBOX_OP_FLUSH_MC, NULL);
	if (ret) {
		netdev_warn(dev, "failed to flush multicast filter: %d\n", ret);
		return;
	}

	for (i = 0; i < count; i++) {
		ret = tc9564_dwmac_vf_mc_msg(hw, TC9564_MBOX_OP_ADD_MC_ADDR,
					     addrs[i]);
		if (ret)
			netdev_warn(dev, "failed to add multicast %pM: %d\n",
				    addrs[i], ret);
	}
}

static int tc9564_dwmac_vf_ping(struct tc9564_vf *hw)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_PING,
			},
		},
	};
	int ret;

	ret = tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
	if (ret == -ETIMEDOUT) /* the PF driver is not loaded yet */
		return -EPROBE_DEFER;

	return ret;
}

static int tc9564_dwmac_vf_release_msg(struct tc9564_vf *hw)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_VF_RELEASE,
			},
		},
	};

	return tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
}

static int tc9564_dwmac_vf_register(struct tc9564_vf *hw)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_VF_REGISTER,
			},
		},
	};
	int ret;

	ret = tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
	if (ret == -EIO) /* rejected by the PF */
		return -ENETDOWN;
	if (ret)
		return ret;

	if (msg.ack.tlv.len != TC9564_MBOX_OP_VF_REGISTER_LEN) {
		ret = -EOPNOTSUPP;
		goto error_release;
	}

	/* channel 0 always belongs to the PF */
	if (!msg.ack.p[0] || msg.ack.p[0] >= RSC_MNG_MAX_DMA_CHAN) {
		ret = -EINVAL;
		goto error_release;
	}

	/* The VF DMA channel depends on the PF queue number */
	if (msg.ack.p[0] != hw->chan)
		dev_info(hw->dev, "DMA channel: %u\n", msg.ack.p[0]);
	hw->chan = msg.ack.p[0];

	return 0;

error_release:
	tc9564_dwmac_vf_release_msg(hw);

	return ret;
}

/* Store and forward mode: the frame must fit the VF MTL TX queue FIFO */
#define TC9564_VF_TX_FIFO_SIZE	4096
#define TC9564_VF_MAX_MTU	(TC9564_VF_TX_FIFO_SIZE - VLAN_ETH_HLEN - \
				 ETH_FCS_LEN)

static int tc9564_dwmac_vf_update_max_mtu(struct tc9564_vf *hw,
					  struct net_device *dev)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_GET_MTU,
			},
		},
	};
	unsigned int max_mtu;
	int ret;

	ASSERT_RTNL();

	ret = tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
	if (ret == -EIO) /* rejected by the PF */
		return -ENETDOWN;
	if (ret)
		return ret;

	if (msg.ack.tlv.len != TC9564_MBOX_OP_GET_MTU_LEN)
		return -EOPNOTSUPP;

	/* The MAC frame size limit is configured by the PF */
	max_mtu = min(get_unaligned_le16(msg.ack.p), TC9564_VF_MAX_MTU);
	if (max_mtu < ETH_MIN_MTU)
		return -EINVAL;

	dev->max_mtu = max_mtu;
	if (dev->mtu > max_mtu) {
		netdev_info(dev, "MTU %u above the PF one, set it to %u\n",
			    dev->mtu, max_mtu);
		WRITE_ONCE(dev->mtu, max_mtu);
		call_netdevice_notifiers(NETDEV_CHANGEMTU, dev);
	}

	return 0;
}

static void tc9564_dwmac_vf_init_chan(struct stmmac_priv *priv,
				      void __iomem *ioaddr,
				      struct stmmac_dma_cfg *dma_cfg,
				      u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_init_chan(priv, ioaddr, dma_cfg, hw->chan);
}

static void tc9564_dwmac_vf_init_rx_chan(struct stmmac_priv *priv,
					 void __iomem *ioaddr,
					 struct stmmac_dma_cfg *dma_cfg,
					 dma_addr_t phy, u32 chan)
{
	u64 translated = phy + TC9564_SLV00_SRC_ADDR;
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_init_rx_chan(priv, ioaddr, dma_cfg, phy, hw->chan);

	writel(upper_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_RxDESC_HADDR(hw->chan));
	writel(lower_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_RxDESC_LADDR(hw->chan));
}

static void tc9564_dwmac_vf_init_tx_chan(struct stmmac_priv *priv,
					 void __iomem *ioaddr,
					 struct stmmac_dma_cfg *dma_cfg,
					 dma_addr_t phy, u32 chan)
{
	u64 translated = phy + TC9564_SLV00_SRC_ADDR;
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_init_tx_chan(priv, ioaddr, dma_cfg, phy, hw->chan);

	writel(upper_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_TxDESC_HADDR(hw->chan));
	writel(lower_32_bits(translated),
	       ioaddr + XGMAC_DMA_CH_TxDESC_LADDR(hw->chan));
}

/* The PF routes the VF frames to the VF DMA channel from MTL RX queue 0,
 * or from the broadcast/multicast MTL RX queue 7, according to the
 * destination address (see tc9564_enable_da_map()), and the MTL RX queue
 * matching the VF DMA channel is not enabled. The VF RX traffic then relies
 * on the PF MTL RX queue configuration (FIFO size, store and forward, flow
 * control), shared with the PF and the other VFs: do not program the MTL RX
 * queue.
 */
static void tc9564_dwmac_vf_dma_rx_mode(struct stmmac_priv *priv,
					void __iomem *ioaddr, int mode,
					u32 chan, int fifosz, u8 qmode)
{
}

static void tc9564_dwmac_vf_dma_tx_mode(struct stmmac_priv *priv,
					void __iomem *ioaddr, int mode,
					u32 chan, int fifosz, u8 qmode)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val, tc;

	dwxgmac2_dma_tx_mode(priv, ioaddr, mode, hw->chan, fifosz, qmode);

	if (qmode != MTL_QUEUE_DCB)
		return;

	/* In DCB mode the queue is scheduled as traffic class Q2TCMAP, which
	 * dwxgmac2_dma_tx_mode() sets to the DMA channel. TC9564 implements
	 * fewer traffic classes (5) than DMA channels (8), and a queue mapped
	 * to a non-existent TC is never scheduled. Map the VF channels beyond
	 * the last TC to the last one.
	 * The VFs use the DMA channels following the PF ones: if the PF uses
	 * more than numtc - TC9564_MAX_ID_VF queues (2 on TC9564), some VFs
	 * share the last TC and its bandwidth.
	 */
	tc = min(hw->chan, priv->dma_cap.numtc - 1);
	val = readl(ioaddr + XGMAC_MTL_TXQ_OPMODE(hw->chan));
	val = u32_replace_bits(val, tc, XGMAC_Q2TCMAP);
	writel(val, ioaddr + XGMAC_MTL_TXQ_OPMODE(hw->chan));

	/* A zero WRR weight would starve the TC, so program a nonzero one.
	 * The TC algorithm is configured by the PF, and only if it uses more
	 * than one TX queue: otherwise the VF TCs keep the reset TX selection
	 * algorithm and the weight is not used.
	 */
	stmmac_set_mtl_tx_queue_weight(priv, priv->hw,
				       priv->plat->tx_queues_cfg[0].weight, tc);
}

static void tc9564_dwmac_vf_enable_dma_irq(struct stmmac_priv *priv,
					   void __iomem *ioaddr,
					   u32 chan, bool rx, bool tx)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val;

	val = readl(hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id));
	if (tx)
		val |= TC9564_MSI_INT_TX(hw->chan);
	if (rx)
		val |= TC9564_MSI_INT_RX(hw->chan);
	writel(val, hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id));
}

static void tc9564_dwmac_vf_disable_dma_irq(struct stmmac_priv *priv,
					    void __iomem *ioaddr, u32 chan,
					    bool rx, bool tx)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val;

	val = readl(hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id));
	if (tx)
		val &= ~TC9564_MSI_INT_TX(hw->chan);
	if (rx)
		val &= ~TC9564_MSI_INT_RX(hw->chan);

	writel(val, hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id));
}

static void tc9564_dwmac_vf_dma_start_tx(struct stmmac_priv *priv,
					 void __iomem *ioaddr, u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_start_tx(priv, ioaddr, hw->chan);
}

static void tc9564_dwmac_vf_dma_stop_tx(struct stmmac_priv *priv,
					void __iomem *ioaddr, u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val;

	val = readl(ioaddr + XGMAC_DMA_CH_TX_CONTROL(hw->chan));
	writel(val & ~XGMAC_TXST, ioaddr + XGMAC_DMA_CH_TX_CONTROL(hw->chan));
}

static void tc9564_dwmac_vf_dma_start_rx(struct stmmac_priv *priv,
					 void __iomem *ioaddr, u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_start_rx(priv, ioaddr, hw->chan);
}

static void tc9564_dwmac_vf_dma_stop_rx(struct stmmac_priv *priv,
					void __iomem *ioaddr, u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_dma_stop_rx(priv, ioaddr, hw->chan);
}

static int tc9564_dwmac_vf_dma_interrupt(struct stmmac_priv *priv,
					 void __iomem *ioaddr,
					 struct stmmac_extra_stats *x,
					 u32 chan, u32 dir)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	return dwxgmac2_dma_interrupt(priv, ioaddr, x, hw->chan, dir);
}

static void tc9564_dwmac_vf_rx_watchdog(struct stmmac_priv *priv,
					void __iomem *ioaddr, u32 riwt,
					u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	writel(riwt & XGMAC_RWT, ioaddr + XGMAC_DMA_CH_Rx_WATCHDOG(hw->chan));
}

static void tc9564_dwmac_vf_set_tx_ring_len(struct stmmac_priv *priv,
					    void __iomem *ioaddr, u32 len,
					    u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	writel(len, ioaddr + XGMAC_DMA_CH_TxDESC_RING_LEN(hw->chan));
}

static void tc9564_dwmac_vf_set_rx_ring_len(struct stmmac_priv *priv,
					    void __iomem *ioaddr, u32 len,
					    u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val = FIELD_PREP(XGMAC_RDRL, len);

	val |= FIELD_PREP(XGMAC_OWRQ, 3);
	writel(val, ioaddr + XGMAC_DMA_CH_RxDESC_RING_LEN(hw->chan));
}

static void tc9564_dwmac_vf_set_rx_tail_ptr(struct stmmac_priv *priv,
					    void __iomem *ioaddr,
					    u32 ptr, u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	writel(ptr, ioaddr + XGMAC_DMA_CH_RxDESC_TAIL_LPTR(hw->chan));
}

static void tc9564_dwmac_vf_set_tx_tail_ptr(struct stmmac_priv *priv,
					    void __iomem *ioaddr, u32 ptr,
					    u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	writel(ptr, ioaddr + XGMAC_DMA_CH_TxDESC_TAIL_LPTR(hw->chan));
}

static void tc9564_dwmac_vf_enable_tso(struct stmmac_priv *priv,
				       void __iomem *ioaddr, bool enable,
				       u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_enable_tso(priv, ioaddr, enable, hw->chan);
}

static void tc9564_dwmac_vf_qmode(struct stmmac_priv *priv,
				  void __iomem *ioaddr, u32 chan, u8 qmode)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_qmode(priv, ioaddr, hw->chan, qmode);
}

static void tc9564_dwmac_vf_set_bfsize(struct stmmac_priv *priv,
				       void __iomem *ioaddr, int bfsize,
				       u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	dwxgmac2_set_bfsize(priv, ioaddr, bfsize, hw->chan);
}

static void tc9564_dwmac_vf_enable_sph(struct stmmac_priv *priv,
				       void __iomem *ioaddr, bool enable,
				       u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val;

	val = readl(ioaddr + XGMAC_DMA_CH_CONTROL(hw->chan));
	if (enable)
		val |= XGMAC_SPH;
	else
		val &= ~XGMAC_SPH;
	writel(val, ioaddr + XGMAC_DMA_CH_CONTROL(hw->chan));
}

static int tc9564_dwmac_vf_enable_tbs(struct stmmac_priv *priv,
				      void __iomem *ioaddr, bool enable,
				      u32 chan)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u32 val;

	if (enable)
		return -EOPNOTSUPP;

	val = readl(ioaddr + XGMAC_DMA_CH_TX_CONTROL(hw->chan));
	writel(val & ~XGMAC_EDSE, ioaddr + XGMAC_DMA_CH_TX_CONTROL(hw->chan));

	return 0;
}

static void tc9564_dwmac_vf_desc_set_addr(struct dma_desc *p, dma_addr_t addr)
{
	u64 translated = addr + TC9564_SLV00_SRC_ADDR;

	p->des0 = cpu_to_le32(lower_32_bits(translated));
	p->des1 = cpu_to_le32(upper_32_bits(translated));
}

static void tc9564_dwmac_vf_desc_set_sec_addr(struct dma_desc *p,
					      dma_addr_t addr,
					      bool is_valid)
{
	u64 translated = addr + TC9564_SLV00_SRC_ADDR;

	p->des2 = cpu_to_le32(lower_32_bits(translated));
	p->des3 = cpu_to_le32(upper_32_bits(translated));
}

static int tc9564_dwmac_vf_hw_setup(struct stmmac_priv *priv)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	struct net_device *dev = priv->dev;
	u8 dma_csr_ch;
	bool sph_en;
	int i, ret;

	/* DMA CSR Channel configuration */
	dma_csr_ch = max(priv->plat->rx_queues_to_use,
			 priv->plat->tx_queues_to_use);
	for (i = 0; i < dma_csr_ch; i++) {
		stmmac_init_chan(priv, priv->ioaddr, priv->plat->dma_cfg, i);
		stmmac_disable_dma_irq(priv, priv->ioaddr, i, 1, 1);
	}

	/* DMA RX Channel Configuration */
	for (i = 0; i < priv->plat->rx_queues_to_use; i++) {
		struct stmmac_rx_queue *rx_q = &priv->dma_conf.rx_queue[i];

		stmmac_init_rx_chan(priv, priv->ioaddr, priv->plat->dma_cfg,
				    rx_q->dma_rx_phy, i);
		stmmac_set_queue_rx_tail_ptr(priv, rx_q, i,
					     rx_q->buf_alloc_num);
	}

	/* DMA TX Channel Configuration */
	for (i = 0; i < priv->plat->tx_queues_to_use; i++) {
		struct stmmac_tx_queue *tx_q = &priv->dma_conf.tx_queue[i];

		stmmac_init_tx_chan(priv, priv->ioaddr, priv->plat->dma_cfg,
				    tx_q->dma_tx_phy, i);
		stmmac_set_queue_tx_tail_ptr(priv, tx_q, i, 0);
	}

	stmmac_dma_operation_mode(priv);

	if (priv->use_riwt) {
		for (i = 0; i < priv->plat->rx_queues_to_use; i++) {
			if (!priv->rx_riwt[i])
				priv->rx_riwt[i] = DEF_DMA_RIWT;

			stmmac_rx_watchdog(priv, priv->ioaddr,
					   priv->rx_riwt[i], i);
		}
	}

	/* set TX and RX rings length */
	stmmac_set_rings_length(priv);
	/* enable TSO, only on the DMA channels supporting TX checksum */
	if (priv->dma_cap.tsoen && (priv->plat->flags & STMMAC_FLAG_TSO_EN) &&
	    !priv->plat->tx_queues_cfg[0].coe_unsupported) {
		for (i = 0; i < priv->plat->tx_queues_to_use; i++) {
			if (!stmmac_tso_channel_permitted(priv, i))
				continue;

			stmmac_enable_tso(priv, priv->ioaddr, true, i);
		}
	}

	/* Enable Split Header */
	sph_en = priv->hw->rx_csum > 0 && priv->sph_active;
	for (i = 0; i < priv->plat->rx_queues_to_use; i++)
		stmmac_enable_sph(priv, priv->ioaddr, sph_en, i);

	/* VLAN tag insertion is enabled in the shared MAC by the PF */

	/* TBS */
	for (i = 0; i < priv->plat->tx_queues_to_use; i++) {
		struct stmmac_tx_queue *tx_q = &priv->dma_conf.tx_queue[i];

		stmmac_enable_tbs(priv, priv->ioaddr,
				  tx_q->tbs & STMMAC_TBS_AVAIL, i);
	}

	/* Configure real RX and TX queues */
	netif_set_real_num_rx_queues(dev, priv->plat->rx_queues_to_use);
	netif_set_real_num_tx_queues(dev, priv->plat->tx_queues_to_use);

	/* Install the VF filter once its DMA channel is running. The PF
	 * programs both the MAC address and the XDCS slot routing it to the
	 * VF DMA channel, since the indirect access registers are shared.
	 */
	ret = tc9564_dwmac_vf_set_macaddr(hw, dev->dev_addr);
	if (ret)
		return ret;

	stmmac_start_all_dma(priv);

	return 0;
}

/* Route all the VF interrupt sources to MSI vector 0, all disabled */
static void tc9564_dwmac_vf_msi_init(struct tc9564_vf *hw)
{
	void __iomem *msi_addr;
	int i;

	msi_addr = hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id);
	writel(0, msi_addr);
	writel(0xfffffffe, msi_addr + TC9564_MSI_MASK_SET_OFFSET);
	writel(0x1, msi_addr + TC9564_MSI_MASK_CLR_OFFSET);
	for (i = 0; i < TC9564_MSI_NUM_VECT; i++)
		writel(0, msi_addr + TC9564_MSI_VECT_SET(i));
}

static void tc9564_dwmac_vf_mbox_irq_enable(struct tc9564_vf *hw, bool enable)
{
	void __iomem *msi_addr;
	u32 val;

	msi_addr = hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id);
	val = readl(msi_addr);
	if (enable)
		val |= TC9564_MSI_INT_MBOX_MASK;
	else
		val &= ~TC9564_MSI_INT_MBOX_MASK;
	writel(val, msi_addr);
}

/* Called on ndo_open and on resume: the VF MSI configuration is lost if the
 * device was powered off. The VF DMA channel is stopped here, so only the mbox
 * source is enabled. The mbox interrupt is then kept enabled until the VF is
 * removed: the PF notifications received by a closed or suspended VF are
 * ignored, and a TC9564_MBOX_OP_PF_DOWN sent before the PF processes
 * TC9564_MBOX_OP_VF_RELEASE is acked.
 */
static void tc9564_dwmac_vf_mbox_irq_start(struct tc9564_vf *hw)
{
	tc9564_dwmac_vf_msi_init(hw);
	tc9564_dwmac_vf_mbox_irq_enable(hw, true);
}

/* TC9564 supports TX checksum insertion only on the first four queues, and
 * TSO depends on it. On the other DMA channels stmmac_features_check() falls
 * back to software checksum, and so to software segmentation.
 */
static void tc9564_dwmac_vf_set_features(struct stmmac_priv *priv)
{
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	bool coe_unsupported = hw->chan >= TC9564_TX_COE_QUEUES;

	if (priv->plat->tx_queues_cfg[0].coe_unsupported == coe_unsupported)
		return;

	priv->plat->tx_queues_cfg[0].coe_unsupported = coe_unsupported;
	/* Update SG, see tc9564_dwmac_vf_fix_features() */
	netdev_update_features(priv->dev);
}

static int tc9564_dwmac_vf_up(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	struct stmmac_dma_conf *dma_conf;
	int i, ret;

	lockdep_assert_held(&hw->lock);

	ret = tc9564_dwmac_vf_register(hw);
	if (ret)
		return ret;

	tc9564_dwmac_vf_set_features(priv);

	ret = tc9564_dwmac_vf_update_max_mtu(hw, dev);
	if (ret)
		goto error_release;

	dma_conf = stmmac_setup_dma_desc(priv, dev->mtu);
	if (IS_ERR(dma_conf)) {
		ret = PTR_ERR(dma_conf);
		goto error_release;
	}

	for (i = 0; i < priv->plat->tx_queues_to_use; i++) {
		if (!(priv->dma_conf.tx_queue[i].tbs & STMMAC_TBS_EN))
			continue;

		dma_conf->tx_queue[i].tbs = priv->dma_conf.tx_queue[i].tbs;
	}
	memcpy(&priv->dma_conf, dma_conf, sizeof(*dma_conf));
	kfree(dma_conf);

	stmmac_reset_queues_param(priv);
	ret = tc9564_dwmac_vf_hw_setup(priv);
	if (ret)
		goto error_free_dma_desc;

	stmmac_init_coalesce(priv);
	ret = stmmac_request_irq(dev);
	if (ret)
		goto error_stop_dma;

	stmmac_enable_all_queues(priv);
	/* The carrier follows the PF link, sent once the VF is registered */
	netif_tx_start_all_queues(priv->dev);
	stmmac_enable_all_dma_irq(priv);
	set_bit(TC9564_VF_STATE_UP, &hw->state);
	tc9564_dwmac_vf_sync_mc(dev);

	return 0;

error_stop_dma:
	tc9564_dwmac_vf_release_msg(hw);
	for (i = 0; i < priv->plat->rx_queues_to_use; i++)
		stmmac_stop_rx(priv, priv->ioaddr, i);
	for (i = 0; i < priv->plat->tx_queues_to_use; i++) {
		stmmac_stop_tx(priv, priv->ioaddr, i);
		hrtimer_cancel(&priv->dma_conf.tx_queue[i].txtimer);
	}
	free_dma_desc_resources(priv, &priv->dma_conf);

	return ret;

error_free_dma_desc:
	free_dma_desc_resources(priv, &priv->dma_conf);
error_release:
	tc9564_dwmac_vf_release_msg(hw);

	return ret;
}

/* Stop the VF DMA channel and free the rings. Only the VF resources are
 * touched, the shared MAC is owned by the PF. RTNL is not required, so it
 * can run on TC9564_MBOX_OP_PF_DOWN. The caller unregisters from the PF
 * before, if needed (see tc9564_dwmac_vf_release()).
 */
static void tc9564_dwmac_vf_down(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	int i;

	lockdep_assert_held(&hw->lock);

	netif_carrier_off(dev);
	stmmac_disable_all_queues(priv);
	for (i = 0; i < priv->plat->tx_queues_to_use; i++)
		hrtimer_cancel(&priv->dma_conf.tx_queue[i].txtimer);
	netif_tx_disable(dev);

	for (i = 0; i < max(priv->plat->rx_queues_to_use,
			    priv->plat->tx_queues_to_use); i++)
		stmmac_disable_dma_irq(priv, priv->ioaddr, i, true, true);
	stmmac_free_irq(dev, REQ_IRQ_ERR_ALL, 0);

	for (i = 0; i < priv->plat->rx_queues_to_use; i++)
		stmmac_stop_rx(priv, priv->ioaddr, i);
	for (i = 0; i < priv->plat->tx_queues_to_use; i++)
		stmmac_stop_tx(priv, priv->ioaddr, i);

	free_dma_desc_resources(priv, &priv->dma_conf);
	clear_bit(TC9564_VF_STATE_UP, &hw->state);
}

static void tc9564_dwmac_vf_release(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	tc9564_dwmac_vf_release_msg(hw);
	tc9564_dwmac_vf_down(dev);
}

/* Stop any access to the shared eMAC, without RTNL. The VF does not
 * unregister on TC9564_MBOX_OP_PF_DOWN: the PF has already unregistered it
 * and the mbox SRAM must not be accessed once PF_DOWN is acked.
 */
static void tc9564_dwmac_vf_quiesce(struct net_device *dev, bool unregister)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	lockdep_assert_held(&hw->lock);

	/* A closed VF is not registered with the PF and does not access the
	 * eMAC. RTNL is not held, so rely on TC9564_VF_STATE_UP and not on
	 * netif_running().
	 */
	if (!test_bit(TC9564_VF_STATE_UP, &hw->state))
		return;

	if (unregister)
		tc9564_dwmac_vf_release(dev);
	else
		tc9564_dwmac_vf_down(dev);
	/* Refuse the ethtool requests until the VF is restored */
	netif_device_detach(dev);
}

/* Restart a running VF if it is not suspended. The PF rejects the
 * registration if the shared eMAC is not running: the VF stays detached
 * until the next TC9564_MBOX_OP_PF_READY.
 */
static void tc9564_dwmac_vf_restore(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	int ret;

	ASSERT_RTNL();
	lockdep_assert_held(&hw->lock);

	if (!netif_running(dev) ||
	    test_bit(TC9564_VF_STATE_SUSPENDED, &hw->state))
		return;

	if (!test_bit(TC9564_VF_STATE_UP, &hw->state)) {
		ret = tc9564_dwmac_vf_up(dev);
		if (ret == -ENETDOWN) {
			/* The PF is down, wait for TC9564_MBOX_OP_PF_READY */
			netdev_dbg(dev, "PF not running, VF not restarted\n");
			return;
		}
		if (ret) {
			netdev_err(dev, "failed to restart the VF: %d\n", ret);
			return;
		}
	}
	netif_device_attach(dev);
}

static void tc9564_dwmac_vf_update_carrier(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	bool link;

	lockdep_assert_held(&hw->lock);

	if (!test_bit(TC9564_VF_STATE_UP, &hw->state))
		return;

	scoped_guard(spinlock_irqsave, &hw->link_lock)
		link = hw->link[TC9564_MBOX_PHY_LINK_FLAGS] &
		       TC9564_MBOX_PHY_LINK_F_UP;

	if (link)
		netif_carrier_on(dev);
	else
		netif_carrier_off(dev);
}

static void tc9564_dwmac_vf_work(struct work_struct *work)
{
	struct tc9564_vf *hw = container_of(work, struct tc9564_vf, work);
	struct net_device *dev = dev_get_drvdata(hw->dev);
	unsigned long events = xchg(&hw->events, 0);

	if (events & BIT(TC9564_VF_EVENT_PF_DOWN)) {
		/* The PF may hold RTNL while waiting for the ack */
		scoped_guard(mutex, &hw->lock)
			tc9564_dwmac_vf_quiesce(dev, false);
		/* The PF waits for the ack before stopping or resetting the
		 * eMAC. Do not access the mbox SRAM once acked.
		 */
		tc9564_dwmac_vf_mbox_reply(hw, TC9564_MBOX_REPLY_ACK);
	}

	if (events & BIT(TC9564_VF_EVENT_PF_READY)) {
		/* PF_READY is posted without waiting for the reply, so RTNL
		 * can be taken here. A running VF registers again with the
		 * PF, it has dropped the VF state.
		 */
		rtnl_lock();
		scoped_guard(mutex, &hw->lock)
			tc9564_dwmac_vf_restore(dev);
		rtnl_unlock();
	}

	if (events & BIT(TC9564_VF_EVENT_SYNC_MC)) {
		guard(mutex)(&hw->lock);
		tc9564_dwmac_vf_sync_mc(dev);
	}

	if (events & BIT(TC9564_VF_EVENT_LINK)) {
		guard(mutex)(&hw->lock);
		tc9564_dwmac_vf_update_carrier(dev);
	}
}

static int tc9564_dwmac_vf_open(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	int ret;

	ret = pm_runtime_resume_and_get(priv->device);
	if (ret < 0)
		return ret;

	scoped_guard(mutex, &hw->lock) {
		/* A closed VF is not registered with the PF and does not
		 * receive the PF notifications. The PF rejects the
		 * registration if the eMAC is not running.
		 */
		tc9564_dwmac_vf_mbox_irq_start(hw);
		ret = tc9564_dwmac_vf_up(dev);
	}
	if (ret)
		pm_runtime_put(priv->device);

	return ret;
}

static int tc9564_dwmac_vf_stop(struct net_device *dev)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	/* The VF DMA channel is already stopped and unregistered if the PF
	 * is down.
	 */
	scoped_guard(mutex, &hw->lock) {
		if (test_bit(TC9564_VF_STATE_UP, &hw->state)) {
			tc9564_dwmac_vf_release(dev);
		}
	}
	/* A closed VF ignores TC9564_MBOX_OP_PF_READY: attach the
	 * netdev detached by TC9564_MBOX_OP_PF_DOWN, the next ndo_open
	 * registers again with the PF.
	 */
	netif_device_attach(dev);
	/* The PF MTU is checked again on the next ndo_open */
	dev->max_mtu = TC9564_VF_MAX_MTU;
	pm_runtime_put(priv->device);

	return 0;
}

static void tc9564_dwmac_vf_set_filter(struct mac_device_info *hw,
				       struct net_device *dev,
				       struct netdev_hw_addr_list *uc,
				       struct netdev_hw_addr_list *mc)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *vf = priv->plat->bsp_priv;

	set_bit(TC9564_VF_EVENT_SYNC_MC, &vf->events);
	schedule_work(&vf->work);
}

static int tc9564_dwmac_vf_set_ringparam(struct net_device *dev,
					 struct ethtool_ringparam *ring,
					 struct kernel_ethtool_ringparam *kring,
					 struct netlink_ext_ack *extack)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	bool running;

	if (!tc9564_ringparam_valid(ring))
		return -EINVAL;

	/* stmmac_set_ringparam() restarts the interface through the stmmac
	 * open/release, bypassing ndo_open/ndo_stop and resetting the shared
	 * eMAC: restart only the VF DMA channel. Synchronize with
	 * TC9564_MBOX_OP_PF_DOWN processing.
	 */
	guard(mutex)(&hw->lock);

	running = test_bit(TC9564_VF_STATE_UP, &hw->state);
	if (running) {
		tc9564_dwmac_vf_release(dev);
	}

	priv->dma_conf.dma_rx_size = ring->rx_pending;
	priv->dma_conf.dma_tx_size = ring->tx_pending;

	return running ? tc9564_dwmac_vf_up(dev) : 0;
}

static int tc9564_dwmac_vf_change_mtu(struct net_device *dev, int new_mtu)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	bool running;

	/* Restart only the VF DMA channel, the MAC frame size limit is
	 * configured by the PF.
	 */
	guard(mutex)(&hw->lock);

	running = test_bit(TC9564_VF_STATE_UP, &hw->state);
	if (running) {
		tc9564_dwmac_vf_release(dev);
	}

	WRITE_ONCE(dev->mtu, new_mtu);

	return running ? tc9564_dwmac_vf_up(dev) : 0;
}

static int tc9564_dwmac_vf_set_mac_address(struct net_device *dev, void *p)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	struct sockaddr *addr = p;
	int ret;

	ret = eth_prepare_mac_addr_change(dev, p);
	if (ret)
		return ret;

	/* A stopped VF installs the new address in tc9564_dwmac_vf_up() */
	guard(mutex)(&hw->lock);
	if (test_bit(TC9564_VF_STATE_UP, &hw->state)) {
		ret = tc9564_dwmac_vf_set_macaddr(hw, (const u8 *)addr->sa_data);
		if (ret)
			return ret;
	}
	eth_commit_mac_addr_change(dev, p);

	return 0;
}

static int tc9564_dwmac_vf_ndo_init(struct net_device *dev)
{
	netdev_features_t vlan_filter = NETIF_F_HW_VLAN_CTAG_FILTER |
					NETIF_F_HW_VLAN_STAG_FILTER;

	/* Run before the netdev ops checks in register_netdevice(). RX
	 * checksum, VLAN stripping and VLAN filtering are configured in the
	 * shared MAC by the PF.
	 */
	dev->hw_features &= ~(NETIF_F_RXCSUM | NETIF_F_HW_VLAN_CTAG_RX |
			      NETIF_F_HW_VLAN_STAG_RX);
	dev->features &= ~vlan_filter;
	dev->vlan_features &= ~vlan_filter;

	return 0;
}

static netdev_features_t tc9564_dwmac_vf_fix_features(struct net_device *dev,
						      netdev_features_t features)
{
	struct stmmac_priv *priv = netdev_priv(dev);

	features = stmmac_netdev_ops.ndo_fix_features(dev, features);
	/* Without TX checksum insertion, the stack segments and checksums
	 * the GSO skbs in software. Large bursts of segments saturate the
	 * CPU and make the throughput unstable: let TCP build linear MSS
	 * sized skbs instead.
	 */
	if (priv->plat->tx_queues_cfg[0].coe_unsupported)
		features &= ~NETIF_F_SG;

	return features;
}

static int tc9564_dwmac_vf_ndo_set_features(struct net_device *dev,
					    netdev_features_t features)
{
	return 0;
}

static int
tc9564_dwmac_vf_get_link_ksettings(struct net_device *dev,
				   struct ethtool_link_ksettings *cmd)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u8 link[TC9564_MBOX_OP_PHY_LINK_LEN];

	scoped_guard(spinlock_irqsave, &hw->link_lock)
		memcpy(link, hw->link, sizeof(link));

	cmd->base.autoneg = link[TC9564_MBOX_PHY_LINK_AUTONEG];
	cmd->base.port = link[TC9564_MBOX_PHY_LINK_PORT];
	cmd->base.eth_tp_mdix = link[TC9564_MBOX_PHY_LINK_MDIX];
	cmd->base.eth_tp_mdix_ctrl = link[TC9564_MBOX_PHY_LINK_MDIX_CTRL];
	cmd->base.master_slave_cfg = link[TC9564_MBOX_PHY_LINK_MS_CFG];
	cmd->base.master_slave_state = link[TC9564_MBOX_PHY_LINK_MS_STATE];
	if (netif_carrier_ok(dev)) {
		cmd->base.speed =
			get_unaligned_le32(&link[TC9564_MBOX_PHY_LINK_SPEED]);
		cmd->base.duplex = link[TC9564_MBOX_PHY_LINK_DUPLEX];
	} else {
		cmd->base.speed = SPEED_UNKNOWN;
		cmd->base.duplex = DUPLEX_UNKNOWN;
	}

	return 0;
}

static void tc9564_dwmac_vf_get_pauseparam(struct net_device *dev,
					   struct ethtool_pauseparam *pause)
{
	struct stmmac_priv *priv = netdev_priv(dev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	u8 flags;

	scoped_guard(spinlock_irqsave, &hw->link_lock)
		flags = hw->link[TC9564_MBOX_PHY_LINK_FLAGS];

	pause->autoneg = !!(flags & TC9564_MBOX_PHY_LINK_F_PAUSE_AN);
	pause->rx_pause = !!(flags & TC9564_MBOX_PHY_LINK_F_RX_PAUSE);
	pause->tx_pause = !!(flags & TC9564_MBOX_PHY_LINK_F_TX_PAUSE);
}

static void tc9564_dwmac_vf_netdev_setup(struct tc9564_vf *hw,
					 struct net_device *dev)
{
	hw->ndev_ops = stmmac_netdev_ops;
	hw->ndev_ops.ndo_open = tc9564_dwmac_vf_open;
	hw->ndev_ops.ndo_stop = tc9564_dwmac_vf_stop;
	/* XDP and AF_XDP setup. stmmac does not advertise the XDP features
	 * without ndo_bpf.
	 */
	hw->ndev_ops.ndo_bpf = NULL;
	hw->ndev_ops.ndo_xdp_xmit = NULL;
	hw->ndev_ops.ndo_xsk_wakeup = NULL;
	/* The VF must not touch the configuration of the MAC shared with the
	 * PF: MAC address and VLAN filters, offloads, TC and PTP.
	 */
	hw->ndev_ops.ndo_change_mtu = tc9564_dwmac_vf_change_mtu;
	hw->ndev_ops.ndo_set_mac_address = tc9564_dwmac_vf_set_mac_address;
	hw->ndev_ops.ndo_init = tc9564_dwmac_vf_ndo_init;
	hw->ndev_ops.ndo_fix_features = tc9564_dwmac_vf_fix_features;
	hw->ndev_ops.ndo_set_features = tc9564_dwmac_vf_ndo_set_features;
	hw->ndev_ops.ndo_vlan_rx_add_vid = NULL;
	hw->ndev_ops.ndo_vlan_rx_kill_vid = NULL;
	hw->ndev_ops.ndo_setup_tc = NULL;
	hw->ndev_ops.ndo_hwtstamp_get = NULL;
	hw->ndev_ops.ndo_hwtstamp_set = NULL;
	dev->netdev_ops = &hw->ndev_ops;

	hw->ethtool_ops = *dev->ethtool_ops;
	hw->ethtool_ops.set_ringparam = tc9564_dwmac_vf_set_ringparam;
	/* The VF owns a single DMA channel */
	hw->ethtool_ops.set_channels = NULL;
	/* The MAC, the link, the RSS and the PTP clock are owned by the PF.
	 * The register dump reads the shared MAC status registers, some of
	 * them cleared on read.
	 */
	hw->ethtool_ops.get_regs = NULL;
	hw->ethtool_ops.get_regs_len = NULL;
	hw->ethtool_ops.nway_reset = NULL;
	hw->ethtool_ops.get_pauseparam = tc9564_dwmac_vf_get_pauseparam;
	hw->ethtool_ops.set_pauseparam = NULL;
	hw->ethtool_ops.self_test = NULL;
	hw->ethtool_ops.set_wol = NULL;
	hw->ethtool_ops.set_eee = NULL;
	hw->ethtool_ops.set_rxfh = NULL;
	hw->ethtool_ops.get_link_ksettings = tc9564_dwmac_vf_get_link_ksettings;
	hw->ethtool_ops.set_link_ksettings = NULL;
	hw->ethtool_ops.get_ts_info = ethtool_op_get_ts_info;
	dev->ethtool_ops = &hw->ethtool_ops;
}

static int tc9564_dwmac_vf_host_irq_status(struct stmmac_priv *priv,
					   struct stmmac_extra_stats *x)
{
	return 0;
}

static const struct stmmac_hwtimestamp tc9564_dwmac_vf_ptp_ops = {};
static const struct stmmac_est_ops tc9564_dwmac_vf_est_ops = {};
static const struct stmmac_tc_ops tc9564_dwmac_vf_tc_ops = {};
static const struct stmmac_mmc_ops tc9564_dwmac_vf_mmc_ops = {};

static int tc9564_dwmac_vf_mac_setup(void *p, struct mac_device_info *mac)
{
	struct stmmac_priv *priv = p;
	struct tc9564_vf *hw = priv->plat->bsp_priv;
	int ret;

	hw->dma = dwxgmac301_dma_ops;
	hw->dma.init_chan = tc9564_dwmac_vf_init_chan;
	hw->dma.init_rx_chan = tc9564_dwmac_vf_init_rx_chan;
	hw->dma.init_tx_chan = tc9564_dwmac_vf_init_tx_chan;
	hw->dma.dma_rx_mode = tc9564_dwmac_vf_dma_rx_mode;
	hw->dma.dma_tx_mode = tc9564_dwmac_vf_dma_tx_mode;
	hw->dma.enable_dma_irq = tc9564_dwmac_vf_enable_dma_irq;
	hw->dma.disable_dma_irq = tc9564_dwmac_vf_disable_dma_irq;
	hw->dma.start_tx = tc9564_dwmac_vf_dma_start_tx;
	hw->dma.stop_tx = tc9564_dwmac_vf_dma_stop_tx;
	hw->dma.start_rx = tc9564_dwmac_vf_dma_start_rx;
	hw->dma.stop_rx = tc9564_dwmac_vf_dma_stop_rx;
	hw->dma.dma_interrupt = tc9564_dwmac_vf_dma_interrupt;
	hw->dma.rx_watchdog = tc9564_dwmac_vf_rx_watchdog;
	hw->dma.set_tx_ring_len = tc9564_dwmac_vf_set_tx_ring_len;
	hw->dma.set_rx_ring_len = tc9564_dwmac_vf_set_rx_ring_len;
	hw->dma.set_rx_tail_ptr = tc9564_dwmac_vf_set_rx_tail_ptr;
	hw->dma.set_tx_tail_ptr = tc9564_dwmac_vf_set_tx_tail_ptr;
	hw->dma.enable_tso = tc9564_dwmac_vf_enable_tso;
	hw->dma.qmode = tc9564_dwmac_vf_qmode;
	hw->dma.set_bfsize = tc9564_dwmac_vf_set_bfsize;
	hw->dma.enable_sph = tc9564_dwmac_vf_enable_sph;
	hw->dma.enable_tbs = tc9564_dwmac_vf_enable_tbs;
	mac->dma = &hw->dma;

	hw->desc = dwxgmac210_desc_ops;
	hw->desc.set_addr = tc9564_dwmac_vf_desc_set_addr;
	hw->desc.set_sec_addr = tc9564_dwmac_vf_desc_set_sec_addr;
	mac->desc = &hw->desc;

	tc9564_dwmac_vf_netdev_setup(hw, priv->dev);

	priv->hw = mac;

	ret = dwxgmac2_setup(priv);
	if (ret)
		return ret;

	hw->mac = dwxgmac210_ops;
	hw->mac.set_filter = tc9564_dwmac_vf_set_filter;
	hw->mac.host_irq_status = tc9564_dwmac_vf_host_irq_status;
	hw->mac.host_mtl_irq_status = NULL;
	/* Disable frame preemption, see stmmac_fpe_supported() */
	hw->mac.fpe_map_preemption_class = NULL;
	mac->mac = &hw->mac;

	mac->ptp = &tc9564_dwmac_vf_ptp_ops;
	mac->est = &tc9564_dwmac_vf_est_ops;
	mac->tc = &tc9564_dwmac_vf_tc_ops;
	mac->mmc = &tc9564_dwmac_vf_mmc_ops;

	return 0;
}

static int tc9564_dwmac_vf_link_pf(struct pci_dev *pdev)
{
	struct device_node *pf_np = dev_of_node(&pci_physfn(pdev)->dev);
	struct platform_device *pf_pdev = NULL;
	struct device_link *link;

	/* The PF is not visible if the VF is assigned to a guest */
	if (!pdev->is_virtfn)
		return 0;

	for_each_child_of_node_scoped(pf_np, bus) {
		struct device_node *np __free(device_node) =
			of_get_compatible_child(bus, "toshiba,tc9564-xgmac");

		if (!np)
			continue;

		pf_pdev = of_find_device_by_node(np);
		if (!pf_pdev)
			return -EPROBE_DEFER;
		break;
	}

	if (!pf_pdev)
		return -ENODEV;

	link = device_link_add(&pdev->dev, &pf_pdev->dev,
			       DL_FLAG_AUTOPROBE_CONSUMER);
	put_device(&pf_pdev->dev);

	if (!link)
		return -EINVAL;

	/* The PF eMAC driver is not bound yet */
	if (link->status == DL_STATE_DORMANT)
		return -EPROBE_DEFER;

	return 0;
}

static int tc9564_dwmac_vf_irq_init(struct pci_dev *pdev,
				    struct plat_stmmacenet_data *plat,
				    struct stmmac_resources *res)
{
	int ret;

	ret = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_MSI);
	if (ret < 0)
		return ret;

	res->irq = pci_irq_vector(pdev, 0);

	return 0;
}

static struct plat_stmmacenet_data *
tc9564_dwmac_vf_plat_alloc(struct pci_dev *pdev, struct tc9564_vf *hw)
{
	struct plat_stmmacenet_data *plat;

	plat = stmmac_plat_dat_alloc(&pdev->dev);
	if (!plat)
		return NULL;

	/* The MDIO controller and the PHY are owned by the PF: do not set
	 * mdio_bus_data, so the VF does not register an MDIO bus.
	 */
	hw->dev = &pdev->dev;

	plat->bsp_priv = hw;
	plat->core_type = DWMAC_CORE_XGMAC;
	plat->dma_cfg->pbl = 32;
	plat->dma_cfg->pblx8 = true;
	plat->host_dma_width = 36;
	plat->force_sf_dma_mode = 1;
	/* Always advertise TSO since the VF DMA channel is known only in
	 * ndo_open, see tc9564_dwmac_vf_set_features().
	 */
	plat->flags |= STMMAC_FLAG_TSO_EN;
	plat->tx_fifo_size = TC9564_VF_TX_FIFO_SIZE;
	plat->rx_fifo_size = 4096;
	plat->tx_queues_cfg[0].mode_to_use = MTL_QUEUE_DCB;
	plat->rx_queues_cfg[0].mode_to_use = MTL_QUEUE_DCB;
	/* WRR weight for the traffic class used when the TX queue is in DCB mode */
	plat->tx_queues_cfg[0].weight = 0x10;
	plat->phy_interface = PHY_INTERFACE_MODE_SGMII;
	plat->max_speed = 10000;
	plat->mac_port_sel_speed = 10000;
	/* Lowered to the PF MTU in tc9564_dwmac_vf_up() */
	plat->maxmtu = TC9564_VF_MAX_MTU;

	plat->mac_setup = tc9564_dwmac_vf_mac_setup;

	return plat;
}

static const struct pci_device_id tc9564_dwmac_vf_ids[] = {
	{ PCI_DEVICE(PCI_VENDOR_ID_TOSHIBA, 0x0221) },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(pci, tc9564_dwmac_vf_ids);

static int tc9564_dwmac_vf_probe(struct pci_dev *pdev,
				 const struct pci_device_id *id)
{
	struct plat_stmmacenet_data *plat;
	struct stmmac_resources res = {};
	struct tc9564_vf *hw;
	void __iomem *addr;
	int ret;
	u32 val;

	hw = devm_kzalloc(&pdev->dev, sizeof(*hw), GFP_KERNEL);
	if (!hw)
		return -ENOMEM;

	ret = devm_mutex_init(&pdev->dev, &hw->mbox_lock);
	if (ret)
		return ret;

	ret = devm_mutex_init(&pdev->dev, &hw->lock);
	if (ret)
		return ret;

	INIT_WORK(&hw->work, tc9564_dwmac_vf_work);
	spin_lock_init(&hw->link_lock);
	hw->link[TC9564_MBOX_PHY_LINK_PORT] = PORT_OTHER;

	ret = tc9564_dwmac_vf_link_pf(pdev);
	if (ret)
		return dev_err_probe(&pdev->dev, ret,
				     "failed to link to the PF eMAC\n");

	plat = tc9564_dwmac_vf_plat_alloc(pdev, hw);
	if (!plat)
		return -ENOMEM;

	ret = pcim_enable_device(pdev);
	if (ret)
		return dev_err_probe(&pdev->dev, ret,
				     "failed enabling PCI dev\n");

	addr = pcim_iomap_region(pdev, 0, pci_name(pdev));
	if (IS_ERR_OR_NULL(addr))
		return dev_err_probe(&pdev->dev, PTR_ERR(addr),
				     "failed mapping PCI BAR0\n");
	hw->br_io = addr;

	val = readl(hw->br_io + REG_RSC_MNG_ID_ADDR);
	if (!(val & RSC_MNG_FN_TYPE_MASK)) /* not VF */
		return dev_err_probe(&pdev->dev, -EINVAL, "invalid type\n");

	hw->pf_id = FIELD_GET(RSC_MNG_PF_FN_MASK, val);
	if (hw->pf_id > TC9564_MAX_ID_PF) /* invalid PF id */
		return dev_err_probe(&pdev->dev, -EINVAL, "invalid PF ID\n");

	hw->id = FIELD_GET(RSC_MNG_VF_FN_MASK, val);
	if (hw->id < TC9564_MIN_ID_VF || hw->id > TC9564_MAX_ID_VF)
		return dev_err_probe(&pdev->dev, -EINVAL, "invalid VF ID\n");

	dev_info(hw->dev, "VF:%d PF:%d\n", hw->id, hw->pf_id);

	addr = pcim_iomap_region(pdev, 2, pci_name(pdev));
	if (IS_ERR_OR_NULL(addr))
		return dev_err_probe(&pdev->dev, PTR_ERR(addr),
				     "failed mapping PCI BAR1\n");
	hw->sram_io = addr + TC9564_MBOX_SRAM_ADDR;

	addr = pcim_iomap_region(pdev, 4, pci_name(pdev));
	if (IS_ERR_OR_NULL(addr))
		return dev_err_probe(&pdev->dev, PTR_ERR(addr),
				     "failed mapping PCI BAR4\n");
	hw->sfr_io = addr;

	pci_set_master(pdev);

	ret = tc9564_dwmac_vf_irq_init(pdev, plat, &res);
	if (ret)
		return ret;

	/* The mbox handler is requested for the whole device lifetime and
	 * shares the MSI vector with the stmmac core (IRQF_SHARED) which
	 * requests it in ndo_open(). The VF interrupt sources, the mbox one
	 * included, are configured in ndo_open() before registering with the
	 * PF: the probe does not write the VF configuration.
	 */
	ret = request_irq(res.irq, tc9564_dwmac_vf_mbox_irq_handler,
			  IRQF_SHARED, "tc9564-vf-mbox", hw);
	if (ret) {
		dev_err_probe(&pdev->dev, ret, "failed to request mbox irq\n");
		goto error_free_irq_vector;
	}

	/* The PF driver must be bound before reading the eMAC registers in
	 * stmmac_dvr_probe(), since the eMAC and the mbox SRAM are clocked by
	 * the PF. Otherwise the request times out and the probe is deferred.
	 * On the host this is guaranteed by tc9564_dwmac_vf_link_pf(), but
	 * not if the VF is assigned to a guest.
	 */
	ret = tc9564_dwmac_vf_ping(hw);
	if (ret) {
		dev_err_probe(&pdev->dev, ret, "failed to reach the PF\n");
		goto error_free_mbox_irq;
	}

	res.addr = hw->sfr_io + TC9564_MAC_BASE(hw->pf_id);
	eth_random_addr(res.mac);

	ret = stmmac_dvr_probe(&pdev->dev, plat, &res);
	if (ret)
		goto error_free_mbox_irq;

	return 0;

error_free_mbox_irq:
	free_irq(res.irq, hw);
error_free_irq_vector:
	pci_free_irq_vectors(pdev);

	return ret;
}

static void tc9564_dwmac_vf_remove(struct pci_dev *pdev)
{
	struct net_device *ndev = dev_get_drvdata(&pdev->dev);
	struct stmmac_priv *priv = netdev_priv(ndev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	/* unregister_netdev() runs tc9564_dwmac_vf_stop() that stops the VF
	 * DMA channel and unregisters from the PF.
	 */
	stmmac_dvr_remove(&pdev->dev);

	tc9564_dwmac_vf_mbox_irq_enable(hw, false);
	free_irq(pci_irq_vector(pdev, 0), hw);
	/* Ack a PF_DOWN received before the mbox interrupt was disabled */
	flush_work(&hw->work);
	pci_free_irq_vectors(pdev);
}

static int tc9564_dwmac_vf_suspend(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	struct stmmac_priv *priv = netdev_priv(ndev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	/* The VF unregisters from the PF and stays down until it is resumed
	 * and registers again. The mbox interrupt is kept enabled, see
	 * tc9564_dwmac_vf_mbox_irq_start().
	 */
	guard(mutex)(&hw->lock);
	set_bit(TC9564_VF_STATE_SUSPENDED, &hw->state);
	tc9564_dwmac_vf_quiesce(ndev, true);

	return 0;
}

static int tc9564_dwmac_vf_resume(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	struct stmmac_priv *priv = netdev_priv(ndev);
	struct tc9564_vf *hw = priv->plat->bsp_priv;

	rtnl_lock();
	scoped_guard(mutex, &hw->lock) {
		if (netif_running(ndev))
			tc9564_dwmac_vf_mbox_irq_start(hw);
		clear_bit(TC9564_VF_STATE_SUSPENDED, &hw->state);
		tc9564_dwmac_vf_restore(ndev);
	}
	rtnl_unlock();

	return 0;
}

static DEFINE_SIMPLE_DEV_PM_OPS(tc9564_dwmac_vf_pm_ops, tc9564_dwmac_vf_suspend,
				tc9564_dwmac_vf_resume);

static struct pci_driver tc9564_dwmac_vf_driver = {
	.name 		= "dwmac-tc9564-vf",
	.id_table	= tc9564_dwmac_vf_ids,
	.probe		= tc9564_dwmac_vf_probe,
	.remove		= tc9564_dwmac_vf_remove,
	.driver.pm	= pm_sleep_ptr(&tc9564_dwmac_vf_pm_ops),
};
module_pci_driver(tc9564_dwmac_vf_driver);

MODULE_DESCRIPTION("Toshiba TC9564 PCIe VF Ethernet Network Driver");
MODULE_AUTHOR("Lorenzo Bianconi <lorenzo.bianconi@oss.qualcomm.com>");
MODULE_LICENSE("GPL");
