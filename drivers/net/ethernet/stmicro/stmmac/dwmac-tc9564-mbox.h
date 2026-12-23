/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * Author: Lorenzo Bianconi <lorenzo.bianconi@oss.qualcomm.com>
 */

#ifndef __DWMAC_TC9564_MBOX_H__
#define __DWMAC_TC9564_MBOX_H__

#define TC9564_MAX_ID_PF		1
#define TC9564_MIN_ID_VF		1
#define TC9564_MAX_ID_VF		3

#define TC9564_MBOX_VF_SEND_RQ_MSG_OFF	1
#define TC9564_MBOX_PF_READ_RQ_MSG_OFF	1
#define TC9564_MBOX_PF_READ_ACK_MSG_OFF	1

#define TC9564_MBOX_DATA_PAYLOAD_SIZE	58
#define TC9564_MBOX_DATA_SIZE		(2 + TC9564_MBOX_DATA_PAYLOAD_SIZE)
#define TC9564_MBOX_ACK_PAYLOAD_SIZE	2
#define TC9564_MBOX_ACK_SIZE		(2 + TC9564_MBOX_ACK_PAYLOAD_SIZE)
#define TC9564_MBOX_MSG_SIZE		(TC9564_MBOX_DATA_SIZE + \
					 TC9564_MBOX_ACK_SIZE)

enum tc9564_mbox_msg_type {
	TC9564_MBOX_MSG_MCU = 0,
	TC9564_MBOX_MSG_PF0,
	TC9564_MBOX_MSG_PF1,
	TC9564_MBOX_MSG_VF0,
	TC9564_MBOX_MSG_VF1,
	TC9564_MBOX_MSG_VF2,
};

struct tc9564_mbox_msg {
	union {
		struct {
			struct {
				u8 type;
				u8 len;
			} tlv;
			u8 p[TC9564_MBOX_ACK_PAYLOAD_SIZE];
		};
		u8 d[TC9564_MBOX_ACK_SIZE];
	} ack;
	union {
		struct {
			struct {
				u8 type;
				u8 len;
			} tlv;
			u8 p[TC9564_MBOX_DATA_PAYLOAD_SIZE];
		};
		u8 d[TC9564_MBOX_DATA_SIZE];
	} data;
};

#define TC9564_MBOX_OP_ADD_MAC_ADDR_LEN		10
#define TC9564_MBOX_OP_VF_REGISTER_LEN		1
#define TC9564_MBOX_OP_GET_MTU_LEN		2
#define TC9564_MBOX_OP_MC_ADDR_LEN		ETH_ALEN
#define TC9564_MBOX_OP_PHY_LINK_LEN		12

/* TC9564_MBOX_OP_PHY_LINK payload offsets, from the PF ethtool link settings */
#define TC9564_MBOX_PHY_LINK_SPEED		0	/* le32 */
#define TC9564_MBOX_PHY_LINK_DUPLEX		4
#define TC9564_MBOX_PHY_LINK_AUTONEG		5
#define TC9564_MBOX_PHY_LINK_PORT		6
#define TC9564_MBOX_PHY_LINK_FLAGS		7
#define  TC9564_MBOX_PHY_LINK_F_UP		BIT(0)
#define  TC9564_MBOX_PHY_LINK_F_PAUSE_AN	BIT(1)
#define  TC9564_MBOX_PHY_LINK_F_RX_PAUSE	BIT(2)
#define  TC9564_MBOX_PHY_LINK_F_TX_PAUSE	BIT(3)
#define TC9564_MBOX_PHY_LINK_MDIX		8
#define TC9564_MBOX_PHY_LINK_MDIX_CTRL		9
#define TC9564_MBOX_PHY_LINK_MS_CFG		10
#define TC9564_MBOX_PHY_LINK_MS_STATE		11

enum tc9564_mbox_opcode {
	TC9564_MBOX_OP_ADD_MAC_ADDR		= 0x01,
	TC9564_MBOX_OP_SET_TX_Q_WEIGHT		= 0x02,
	TC9564_MBOX_OP_CFG_CBS			= 0x03,
	TC9564_MBOX_OP_SET_TX_Q_PRIOR		= 0x04,
	TC9564_MBOX_OP_RESET_EEE_MODE		= 0x05,
	TC9564_MBOX_OP_VF_IOCTL			= 0x06,
	TC9564_MBOX_OP_VF_ETHTOOL		= 0x07,
	TC9564_MBOX_OP_VF_ADD_MAC		= 0x08,
	TC9564_MBOX_OP_VF_DELETE_MAC		= 0x09,
	TC9564_MBOX_OP_VF_ADD_VLAN		= 0x10,
	TC9564_MBOX_OP_VF_DELETE_VLAN		= 0x11,
	TC9564_MBOX_OP_SET_DMA_TX_MODE		= 0x12,
	/* PF -> VF: the PF link state, see TC9564_MBOX_PHY_LINK_*. Sent to the
	 * registered VFs on the PF link changes and once the VF is registered.
	 */
	TC9564_MBOX_OP_PHY_LINK			= 0x13,
	TC9564_MBOX_OP_SETUP_CBS		= 0x14,
	TC9564_MBOX_OP_RX_CRC			= 0x15,
	TC9564_MBOX_OP_RX_CSUM			= 0x16,
	TC9564_MBOX_OP_DRV_CAP			= 0x17,
	TC9564_MBOX_OP_VF_GET_MII_PHY		= 0x22,
	TC9564_MBOX_OPGET_PAUSE_PARAM_2		= 0x23,
	TC9564_MBOX_OP_GET_UMAC_ADDR		= 0x24,
	TC9564_MBOX_OPRESET			= 0x25,
	TC9564_MBOX_OP_DMA_CH_TLPTR		= 0x28,
	TC9564_MBOX_OP_SETUP_ETF		= 0x2f,
	TC9564_MBOX_OP_FLR			= 0x32,
	TC9564_MBOX_OP_DMA_ERR			= 0x33,
	/* PF -> VF: the PF is going to stop or reset the shared eMAC. Sent
	 * only to the registered VFs, that are unregistered by the PF. The VF
	 * stops its DMA channel and any eMAC/SRAM access, then acks. It waits
	 * for TC9564_MBOX_OP_PF_READY to register again.
	 */
	TC9564_MBOX_OP_PF_DOWN			= 0x35,
	/* PF -> VF: the shared eMAC has been (re)initialized by the PF */
	TC9564_MBOX_OP_PF_READY			= 0x36,
	/* VF -> PF: the VF DMA channel is stopped, do not notify it anymore */
	TC9564_MBOX_OP_VF_RELEASE		= 0x37,
	/* VF -> PF: the VF is going to start its DMA channel. The PF rejects
	 * the request if the shared eMAC is not running, otherwise it replies
	 * with the VF DMA channel and notifies the VF with
	 * TC9564_MBOX_OP_PF_DOWN before stopping or resetting the eMAC.
	 */
	TC9564_MBOX_OP_VF_REGISTER		= 0x38,
	/* VF -> PF: check the PF driver is bound, no side effect */
	TC9564_MBOX_OP_PING			= 0x39,
	/* VF -> PF: get the PF MTU (le16), the VF must be registered */
	TC9564_MBOX_OP_GET_MTU			= 0x3a,
	/* VF -> PF: add a multicast address to the VF filter, the VF must be
	 * registered. The PF drops the VF multicast filter when the VF is
	 * unregistered or sends TC9564_MBOX_OP_FLUSH_MC.
	 */
	TC9564_MBOX_OP_ADD_MC_ADDR		= 0x3b,
	TC9564_MBOX_OP_FLUSH_MC			= 0x3c,
	TC9564_MBOX_OP_ACK_MSG			= 0xff,
};

#define REG_RSC_MNG_ID_ADDR		0x2000
#define RSC_MNG_FN_TYPE_MASK		BIT(16)
#define RSC_MNG_VF_FN_MASK		GENMASK(11, 8)
#define RSC_MNG_PF_FN_MASK		GENMASK(3, 0)

#define REG_RSC_MNG_CTRL_ADDR		0x2004
#define RSC_MNG_DMA_CHAN_MASK(_n)	GENMASK(3 + ((_n) << 2), (_n) << 2)
#define RSC_MNG_MAX_DMA_CHAN		8

#define REG_RSC_MNG_INT_CTRL_ADDR	0x200c
#define RSC_MCU_IRQ_MASK		BIT(4)
#define RSC_VF2_IRQ_MASK		BIT(3)
#define RSC_VF1_IRQ_MASK		BIT(2)
#define RSC_VF0_IRQ_MASK		BIT(1)
#define RSC_PF_IRQ_MASK			BIT(0)

#define REG_RSC_MNG_INT_ST_ADDR		0x2010
#define RSC_ST_IRQ_MCU_MASK		BIT(4)
#define RSC_ST_IRQ_VF2_MASK		BIT(3)
#define RSC_ST_IRQ_VF1_MASK		BIT(2)
#define RSC_ST_IRQ_VF0_MASK		BIT(1)
#define RSC_ST_IRQ_PF_MASK		BIT(0)
#define RSC_ST_IRQ_STATUS_MASK		(RSC_ST_IRQ_MCU_MASK | \
					 RSC_ST_IRQ_VF2_MASK | \
					 RSC_ST_IRQ_VF1_MASK | \
					 RSC_ST_IRQ_VF0_MASK | \
					 RSC_ST_IRQ_PF_MASK)

#define TC9564_MBOX_SRAM_ADDR		0x47060

/* Time given to a VF to quiesce before the PF stops the shared eMAC */
#define TC9564_MBOX_PF_DOWN_TIMEOUT_US	(1 * USEC_PER_SEC)

enum {
	TC9564_MBOX_REPLY_ACK = 1,
	TC9564_MBOX_REPLY_NACK,
};

#endif /* __DWMAC_TC9564_MBOX_H__ */
