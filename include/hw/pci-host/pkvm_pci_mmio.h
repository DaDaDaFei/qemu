/*
 * Machine-level PCI MMIO allocator for pKVM passthrough BARs
 *
 * pKVM protected guests have no firmware to enumerate PCI and program
 * BARs.  QEMU must therefore assign guest PCI MMIO addresses before the
 * guest starts (mirroring crosvm's pre-boot BAR allocation), and those
 * addresses must stay fixed once registered with the hypervisor.
 *
 * Copyright (c) 2026 pKVM-IA project
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */
#ifndef HW_PCI_HOST_PKVM_PCI_MMIO_H
#define HW_PCI_HOST_PKVM_PCI_MMIO_H

#include "qemu/osdep.h"

typedef struct PkvmPciMmioRegion {
    uint16_t segment;
    uint8_t bus;
    uint8_t devfn;
    uint8_t bar_idx;
    uint64_t gpa;
    uint64_t size;
    bool is_64bit;
    bool is_prefetchable;
} PkvmPciMmioRegion;

/*
 * Monotonic bump allocator over the q35 low (32-bit) and high (64-bit)
 * PCI MMIO windows.  The cursor only moves forward; released or never
 * used addresses are not handed out again, so a GPA once registered
 * with the pKVM hypervisor is never recycled for another device.
 */
typedef struct PkvmPciMmioAllocator {
    uint64_t low_start, low_end, low_cursor;
    uint64_t high_start, high_end, high_cursor;
    GArray *reserved;   /* PkvmPciMmioReserved[] */
    GArray *allocated;  /* PkvmPciMmioRegion[] */
} PkvmPciMmioAllocator;

typedef struct PkvmPciMmioReserved {
    uint64_t start;
    uint64_t end;       /* exclusive */
} PkvmPciMmioReserved;

/*
 * Creates an allocator over [low_start, low_end) and
 * [high_start, high_end).  Returns NULL on invalid windows.
 */
PkvmPciMmioAllocator *pkvm_pci_mmio_allocator_new(uint64_t low_start,
                                                  uint64_t low_end,
                                                  uint64_t high_start,
                                                  uint64_t high_end);
void pkvm_pci_mmio_allocator_free(PkvmPciMmioAllocator *alloc);

/*
 * Reserves [start, end) (exclusive); allocations avoid it.
 * Returns -EINVAL for empty or reversed ranges.
 */
int pkvm_pci_mmio_reserve(PkvmPciMmioAllocator *alloc, uint64_t start,
                          uint64_t end);

/*
 * Allocates a pow2-sized region for the given device/BAR.
 * 32-bit BARs use the low window; 64-bit BARs prefer the high window
 * and fall back to the low window.  @alignment is a minimum alignment
 * requirement in addition to the natural size alignment.
 * Returns 0 on success with the GPA in *@gpa.
 */
int pkvm_pci_mmio_allocate(PkvmPciMmioAllocator *alloc, uint16_t segment,
                           uint8_t bus, uint8_t devfn, uint8_t bar_idx,
                           uint64_t size, uint64_t alignment,
                           bool is_64bit, bool is_prefetchable,
                           uint64_t *gpa);

/*
 * Removes the region of a device BAR from the allocated set.  The
 * address is not reused (the cursor does not move back).
 */
int pkvm_pci_mmio_release(PkvmPciMmioAllocator *alloc, uint16_t segment,
                          uint8_t bus, uint8_t devfn, uint8_t bar_idx);

bool pkvm_pci_mmio_is_allocated(const PkvmPciMmioAllocator *alloc,
                                uint16_t segment, uint8_t bus,
                                uint8_t devfn, uint8_t bar_idx);

const PkvmPciMmioRegion *pkvm_pci_mmio_find(const PkvmPciMmioAllocator *alloc,
                                            uint16_t segment, uint8_t bus,
                                            uint8_t devfn, uint8_t bar_idx);

#endif /* HW_PCI_HOST_PKVM_PCI_MMIO_H */
