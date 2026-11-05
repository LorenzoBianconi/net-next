// SPDX-License-Identifier: GPL-2.0
//Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.

#include <linux/pci.h>
#include "dwmac-tc9564-mbox.h"
#include "stmmac.h"

/* MSIGEN Registers */
#define TC9564_MSI_BASE					0xf000
#define TC9564_MSI_PF1_OFFSET				0x0100
#define TC9564_MSI_OUT_EN_ADDR(_p, _v)			\
	(TC9564_MSI_BASE +				\
	 TC9564_MSI_PF1_OFFSET + ((_v) * 0x0100) +	\
	 ((_p) * 0x300))
#define TC9564_MSI_INT_MBOX_MASK			BIT(21)

struct tc9564_vf {
	struct device *dev;

	void __iomem *br_io;
	void __iomem *sram_io;
	void __iomem *sfr_io;

	int id;
	int pf_id;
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

static int tc9564_dwmac_vf_mobx_get_reply_status(struct tc9564_vf *hw,
						 enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	u8 reply[TC9564_MBOX_ACK_SIZE] = {};
	void __iomem *addr = hw->sram_io;

	addr += index * sizeof(struct tc9564_mbox_msg);
	memcpy_fromio(reply, addr, sizeof(reply));

	return reply[0];
}

static int tc9564_dwmac_vf_mbox_write(struct tc9564_vf *hw,
				      struct tc9564_mbox_msg *msg,
				      enum tc9564_mbox_msg_type src)
{
	int index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	void __iomem *addr = hw->sram_io;

	addr += (index + TC9564_MBOX_VF_SEND_RQ_MSG_OFF) * sizeof(*msg);
	memcpy_toio(addr, msg, sizeof(*msg));

	return 0;
}

static int tc9564_dwmac_vf_mbox_read(struct tc9564_vf *hw,
				     enum tc9564_mbox_msg_type src)
{
	int ret, index = tc9564_dwmac_vf_mbox_get_index(hw, src);
	void __iomem *addr = hw->sram_io;
	struct tc9564_mbox_msg msg = {};

	addr += index * sizeof(msg);
	memcpy_fromio(&msg, addr, sizeof(msg));

	switch (msg.data.tlv.type) {
	case TC9564_MBOX_OP_PHY_LINK:
		msg.ack.tlv.type = TC9564_MBOX_REPLY_ACK;
		msg.data.tlv.type = TC9564_MBOX_OP_ACK_MSG;
		ret = tc9564_dwmac_vf_mbox_write(hw, &msg, src);
		if (ret)
			return ret;
		break;
	case TC9564_MBOX_OP_ACK_MSG:
		dev_info(hw->dev, "DONE\n");
		break;
	default:
		return -EOPNOTSUPP;
	}

	return 0;
}

static int tc9564_dwmac_vf_mbox_send_msg(struct tc9564_vf *hw,
					 struct tc9564_mbox_msg *msg,
					 enum tc9564_mbox_msg_type src)
{
	int ret = tc9564_dwmac_vf_mbox_write(hw, msg, src);
	u32 val;

	if (ret)
		return ret;

	ret = tc9564_dwmac_vf_trigger_irq(hw, src);
	if (ret)
		return ret;

	ret = read_poll_timeout(tc9564_dwmac_vf_mobx_get_reply_status,
				val, val == TC9564_MBOX_REPLY_ACK,
				USEC_PER_MSEC, 100 * USEC_PER_MSEC,
				false, hw, src);
	if (ret)
		return ret;

	return tc9564_dwmac_vf_mbox_read(hw, src);
}


static int tc9564_dwmac_vf_mbox_irq_hander(struct tc9564_vf *hw)
{
	enum tc9564_mbox_msg_type src;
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
		return -EINVAL;
	}

	return tc9564_dwmac_vf_mbox_read(hw, src);
}

static irqreturn_t tc9564_dwmac_vf_irq_handler(int irq, void *priv)
{
	struct tc9564_vf *hw = priv;

	tc9564_dwmac_vf_mbox_irq_hander(hw);

	return IRQ_HANDLED;
}

static int tc9564_dwmac_vf_msi_init(struct tc9564_vf *hw)
{
	writel(TC9564_MSI_INT_MBOX_MASK,
	       hw->sfr_io + TC9564_MSI_OUT_EN_ADDR(hw->pf_id, hw->id));

	return 0;
}

static int tc9564_dwmac_vf_get_link_status(struct tc9564_vf *hw)
{
	struct tc9564_mbox_msg msg = {
		.data = {
			.tlv = {
				.type = TC9564_MBOX_OP_VF_GET_LINK_STATUS,
			},
		},
	};

	return tc9564_dwmac_vf_mbox_send_msg(hw, &msg, hw->pf_id + 1);
}

static const struct pci_device_id tc9564_dwmac_vf_ids[] = {
	{ PCI_DEVICE(PCI_VENDOR_ID_TOSHIBA, 0x0221) },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(pci, tc9564_dwmac_vf_ids);

static int tc9564_dwmac_vf_probe(struct pci_dev *pdev,
				 const struct pci_device_id *id)
{
	struct tc9564_vf *hw;
	void __iomem *addr;
	int ret, irq;
	u32 val;

	hw = devm_kzalloc(&pdev->dev, sizeof(*hw), GFP_KERNEL);
	if (!hw)
		return -ENOMEM;

	hw->dev = &pdev->dev;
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
	/* dma_set_mask_and_coherent() */

	ret = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_MSI);
	if (ret < 0)
		return ret;

	irq = pci_irq_vector(pdev, 0);
	ret = devm_request_irq(&pdev->dev, irq, tc9564_dwmac_vf_irq_handler,
			       IRQF_NO_SUSPEND, KBUILD_MODNAME, hw);
	if (ret)
		goto error_free_irq_vector;

	ret = tc9564_dwmac_vf_msi_init(hw);
	if (ret)
		return ret;

	msleep(3000); /* FIXME */
	tc9564_dwmac_vf_get_link_status(hw);

	return 0;

error_free_irq_vector:
	pci_free_irq_vectors(pdev);

	return ret;
}

static struct pci_driver tc9564_dwmac_vf_driver = {
	.name 		= "dwmac-tc9564-vf",
	.id_table	= tc9564_dwmac_vf_ids,
	.probe		= tc9564_dwmac_vf_probe,
};
module_pci_driver(tc9564_dwmac_vf_driver);

MODULE_DESCRIPTION("Toshiba TC9564 PCIe VF Ethernet Network Driver");
MODULE_AUTHOR("Lorenzo Bianconi <lorenzo.bianconi@oss.qualcomm.com>");
MODULE_LICENSE("GPL");
