/*
 * Machine-level PCI MMIO allocator for pKVM passthrough BARs
 *
 * Copyright (c) 2026 pKVM-IA project
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/host-utils.h"
#include "hw/pci-host/pkvm_pci_mmio.h"

#define PKVM_MMIO_WINDOW_NONE 0

PkvmPciMmioAllocator *pkvm_pci_mmio_allocator_new(uint64_t low_start,
                                                  uint64_t low_end,
                                                  uint64_t high_start,
                                                  uint64_t high_end)
{
    PkvmPciMmioAllocator *alloc;

    if (low_start >= low_end || high_start >= high_end) {
        return NULL;
    }

    alloc = g_new0(PkvmPciMmioAllocator, 1);
    alloc->low_start = low_start;
    alloc->low_end = low_end;
    alloc->low_cursor = low_start;
    alloc->high_start = high_start;
    alloc->high_end = high_end;
    alloc->high_cursor = high_start;
    alloc->reserved = g_array_new(false, false,
                                  sizeof(PkvmPciMmioReserved));
    alloc->allocated = g_array_new(false, false, sizeof(PkvmPciMmioRegion));
    return alloc;
}

void pkvm_pci_mmio_allocator_free(PkvmPciMmioAllocator *alloc)
{
    if (!alloc) {
        return;
    }

    g_array_free(alloc->reserved, true);
    g_array_free(alloc->allocated, true);
    g_free(alloc);
}

int pkvm_pci_mmio_reserve(PkvmPciMmioAllocator *alloc, uint64_t start,
                          uint64_t end)
{
    PkvmPciMmioReserved r;

    if (!alloc) {
        return -EINVAL;
    }
    if (start >= end) {
        /* empty or reversed ranges would silently overlap everything */
        return -EINVAL;
    }

    r.start = start;
    r.end = end;
    g_array_append_val(alloc->reserved, r);
    return 0;
}

/*
 * Returns true when [start, end) overlaps a reserved or allocated
 * region, and stores the largest conflicting end address (exclusive)
 * in *@conflict_end.  When no conflict is found *@conflict_end is
 * unchanged; callers must not use it in that case.
 */
static bool pkvm_mmio_find_conflict(const PkvmPciMmioAllocator *alloc,
                                    uint64_t start, uint64_t end,
                                    uint64_t *conflict_end)
{
    bool found = false;
    uint64_t max_end = 0;
    int i;

    for (i = 0; i < alloc->reserved->len; i++) {
        const PkvmPciMmioReserved *r =
            &g_array_index(alloc->reserved, PkvmPciMmioReserved, i);

        if (r->start < end && start < r->end) {
            found = true;
            max_end = MAX(max_end, r->end);
        }
    }

    for (i = 0; i < alloc->allocated->len; i++) {
        const PkvmPciMmioRegion *g =
            &g_array_index(alloc->allocated, PkvmPciMmioRegion, i);

        if (g->gpa < end && start < g->gpa + g->size) {
            found = true;
            max_end = MAX(max_end, g->gpa + g->size);
        }
    }

    if (found) {
        *conflict_end = max_end;
    }
    return found;
}

/*
 * Tries to allocate [size] bytes with at least @align alignment from
 * the window [win_start, win_end), advancing *@cursor monotonically
 * and skipping over conflicting regions.
 */
static int pkvm_mmio_alloc_from_window(const PkvmPciMmioAllocator *alloc,
                                       uint64_t *cursor,
                                       uint64_t win_start, uint64_t win_end,
                                       uint64_t size, uint64_t align,
                                       uint64_t *gpa)
{
    uint64_t s = MAX(*cursor, win_start);
    uint64_t conflict_end;

    for (;;) {
        uint64_t e;
        uint64_t prev_s = s;

        /* align, watching for overflow */
        if (s > UINT64_MAX - (align - 1)) {
            return -ENOSPC;
        }
        s = ROUND_UP(s, align);

        if (s > UINT64_MAX - size) {
            return -ENOSPC;
        }
        e = s + size;

        if (s < win_start || e > win_end) {
            return -ENOSPC;
        }

        if (pkvm_mmio_find_conflict(alloc, s, e, &conflict_end)) {
            /* skip past the conflicting region and retry; the conflict
             * end is always > s, guaranteeing forward progress */
            s = conflict_end;
            if (s <= prev_s) {
                return -ENOSPC;
            }
            continue;
        }

        *cursor = e;
        *gpa = s;
        return 0;
    }
}

static const PkvmPciMmioRegion *pkvm_mmio_lookup(
    const PkvmPciMmioAllocator *alloc, uint16_t segment, uint8_t bus,
    uint8_t devfn, uint8_t bar_idx)
{
    int i;

    for (i = 0; i < alloc->allocated->len; i++) {
        const PkvmPciMmioRegion *g =
            &g_array_index(alloc->allocated, PkvmPciMmioRegion, i);

        if (g->segment == segment && g->bus == bus && g->devfn == devfn &&
            g->bar_idx == bar_idx) {
            return g;
        }
    }
    return NULL;
}

bool pkvm_pci_mmio_is_allocated(const PkvmPciMmioAllocator *alloc,
                                uint16_t segment, uint8_t bus,
                                uint8_t devfn, uint8_t bar_idx)
{
    if (!alloc) {
        return false;
    }
    return pkvm_mmio_lookup(alloc, segment, bus, devfn, bar_idx) != NULL;
}

const PkvmPciMmioRegion *pkvm_pci_mmio_find(const PkvmPciMmioAllocator *alloc,
                                            uint16_t segment, uint8_t bus,
                                            uint8_t devfn, uint8_t bar_idx)
{
    if (!alloc) {
        return NULL;
    }
    return pkvm_mmio_lookup(alloc, segment, bus, devfn, bar_idx);
}

int pkvm_pci_mmio_allocate(PkvmPciMmioAllocator *alloc, uint16_t segment,
                           uint8_t bus, uint8_t devfn, uint8_t bar_idx,
                           uint64_t size, uint64_t alignment,
                           bool is_64bit, bool is_prefetchable,
                           uint64_t *gpa)
{
    PkvmPciMmioRegion r;
    uint64_t addr;
    uint64_t align;
    int ret;

    if (!alloc) {
        return -EINVAL;
    }
    /* PCI BAR sizes are powers of two */
    if (size == 0 || !is_power_of_2(size)) {
        return -EINVAL;
    }
    if (alignment == 0 || !is_power_of_2(alignment)) {
        return -EINVAL;
    }
    if (pkvm_mmio_lookup(alloc, segment, bus, devfn, bar_idx)) {
        return -EEXIST;
    }

    align = MAX(size, alignment);

    if (is_64bit) {
        ret = pkvm_mmio_alloc_from_window(alloc, &alloc->high_cursor,
                                          alloc->high_start, alloc->high_end,
                                          size, align, &addr);
        if (ret == -ENOSPC) {
            /* 64-bit BARs may also live below 4G */
            ret = pkvm_mmio_alloc_from_window(alloc, &alloc->low_cursor,
                                              alloc->low_start,
                                              alloc->low_end,
                                              size, align, &addr);
        }
    } else {
        ret = pkvm_mmio_alloc_from_window(alloc, &alloc->low_cursor,
                                          alloc->low_start, alloc->low_end,
                                          size, align, &addr);
    }
    if (ret) {
        return ret;
    }

    r.segment = segment;
    r.bus = bus;
    r.devfn = devfn;
    r.bar_idx = bar_idx;
    r.gpa = addr;
    r.size = size;
    r.is_64bit = is_64bit;
    r.is_prefetchable = is_prefetchable;
    g_array_append_val(alloc->allocated, r);

    *gpa = addr;
    return 0;
}

int pkvm_pci_mmio_release(PkvmPciMmioAllocator *alloc, uint16_t segment,
                          uint8_t bus, uint8_t devfn, uint8_t bar_idx)
{
    int i;

    if (!alloc) {
        return -ENOENT;
    }

    for (i = 0; i < alloc->allocated->len; i++) {
        const PkvmPciMmioRegion *g =
            &g_array_index(alloc->allocated, PkvmPciMmioRegion, i);

        if (g->segment == segment && g->bus == bus && g->devfn == devfn &&
            g->bar_idx == bar_idx) {
            g_array_remove_index(alloc->allocated, i);
            /* the cursor does not move back: the address is never
             * reused for another device */
            return 0;
        }
    }
    return -ENOENT;
}
