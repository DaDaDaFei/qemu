/*
 * q35 integration of the pKVM PCI MMIO allocator
 *
 * Creates the allocator from the actual q35 address space layout:
 * low window from the MCH pci hole, high window from the 64-bit hole,
 * with the ECAM/MMCONFIG area always reserved.
 *
 * Copyright (c) 2026 pKVM-IA project
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "hw/pci-host/q35.h"
#include "hw/pci-host/pkvm_pci_mmio.h"
#include "hw/pci/pcie_host.h"

#define Q35_PKVM_ECAM_DEFAULT_SIZE  (256 * 1024 * 1024)

/*
 * Reserves the ECAM (MMCONFIG) area.  Even when firmware never enabled
 * it (base_addr unmapped, the default for pKVM direct boot), the guest
 * kernel accesses ECAM at the default PCIEXBAR address through its own
 * pKVM MMIO handlers, so the region must not be handed to any BAR.
 */
static int q35_pkvm_reserve_ecam(PkvmPciMmioAllocator *alloc,
                                 PCIExpressHost *pehb)
{
    uint64_t base;
    uint64_t size;

    if (pehb->base_addr == PCIE_BASE_ADDR_UNMAPPED) {
        base = MCH_HOST_BRIDGE_PCIEXBAR_DEFAULT;
        size = Q35_PKVM_ECAM_DEFAULT_SIZE;
    } else {
        base = pehb->base_addr;
        size = pehb->size;
    }

    if (size == 0 || base > UINT64_MAX - size) {
        return -EINVAL;
    }

    return pkvm_pci_mmio_reserve(alloc, base, base + size);
}

/*
 * Creates the machine allocator.  @hole64_start is the start of the
 * 64-bit PCI hole as computed by q35 (guest firmware resource view or
 * the fixed default).  Returns NULL and frees the partial allocator on
 * any failure.
 */
PkvmPciMmioAllocator *q35_pkvm_create_allocator(Q35PCIHost *s,
                                                uint64_t hole64_start)
{
    MCHPCIState *mch = &s->mch;
    PCIExpressHost *pehb = PCIE_HOST_BRIDGE(s);
    PkvmPciMmioAllocator *alloc;
    uint64_t low_start, low_end;
    uint64_t high_end;

    /* low window: the MCH pci hole, [below 4G RAM, IOAPIC) */
    if (range_is_empty(&mch->pci_hole)) {
        return NULL;
    }
    low_start = range_lob(&mch->pci_hole);
    low_end = range_upb(&mch->pci_hole) + 1;
    if (low_start >= low_end) {
        return NULL;
    }

    /* high window: [hole64_start, ROUND_UP(start + size, 1GiB)),
     * computed step by step to catch overflow */
    if (hole64_start > UINT64_MAX - mch->pci_hole64_size) {
        return NULL;
    }
    high_end = hole64_start + mch->pci_hole64_size;
    if (high_end > UINT64_MAX - ((1ULL << 30) - 1)) {
        return NULL;
    }
    high_end = ROUND_UP(high_end, 1ULL << 30);

    alloc = pkvm_pci_mmio_allocator_new(low_start, low_end,
                                        hole64_start, high_end);
    if (!alloc) {
        return NULL;
    }

    if (q35_pkvm_reserve_ecam(alloc, pehb)) {
        pkvm_pci_mmio_allocator_free(alloc);
        return NULL;
    }

    return alloc;
}
