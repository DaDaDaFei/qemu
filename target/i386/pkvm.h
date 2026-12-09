/*
 * QEMU pKVM-IA protected guest support (ProtectedWithoutFirmware)
 *
 * Implements the crosvm "ProtectedWithoutFirmware" model on top of the
 * standard QEMU x86 confidential-guest framework:
 *
 *   - VM type 28 (KVM_X86_PKVM_PROTECTED_VM) passed to KVM_CREATE_VM
 *   - no BIOS/firmware: kernel, setup, cmdline, GDT/IDT and identity-mapped
 *     page tables are written straight into guest RAM by QEMU, and the BSP
 *     starts at the 64-bit kernel entry point
 *   - ptdev registration (PCI ID + MMIO metadata) for VFIO passthrough
 *
 * Copyright (c) 2026 pKVM-IA project
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */
#ifndef TARGET_I386_PKVM_H
#define TARGET_I386_PKVM_H

#include "qemu/osdep.h"
#include "confidential-guest.h"

/*
 * Forward declarations only.  This header is compiled into
 * pkvm-stub.c for non-KVM (including non-Linux host) builds, where
 * <linux/kvm.h> is unavailable; the stubs only pass these types by
 * pointer.
 */
struct kvm_msrs;
struct kvm_protected_vm_ptdev_mmio_range;

#define TYPE_PKVM_GUEST "pkvm-guest"

OBJECT_DECLARE_TYPE(PkvmGuest, PkvmGuestClass, PKVM_GUEST)

struct PkvmGuest {
    /* <private> */
    X86ConfidentialGuest parent_obj;

    /* <public> */
    /*
     * Optional firmware GPA (KVM_CAP_X86_PROTECTED_VM_FLAGS_SET_FW_GPA).
     * 0 means "no firmware" (ProtectedWithoutFirmware): the kernel is
     * booted directly and no pvmfw handoff is performed.
     */
    uint64_t firmware_gpa;
};

struct PkvmGuestClass {
    /* <private> */
    X86ConfidentialGuestClass parent;
};

/*
 * Returns true when the current machine was configured with
 * -object pkvm-guest (confidential-guest-support=<id>).
 */
bool pkvm_enabled(void);

/*
 * Direct boot (no firmware).  Reads -kernel/-initrd/-append from the
 * current machine, builds boot_params/e820, and writes the kernel image,
 * command line, GDT/IDT and identity page tables into guest RAM.
 */
void pkvm_direct_boot_load_kernel(void);

/*
 * Prepares the BSP for 64-bit direct entry once the kernel image has been
 * loaded (CR0/CR3/CR4, EFER, segments, RIP/RSP/RSI).  Called from the x86
 * CPU reset hook and re-invoked after image loading.
 */
void pkvm_direct_boot_setup_vcpu(void);

/*
 * MSR allow-list, matching the pKVM hypervisor's pkvm_set_msr() policy.
 * Used to filter KVM_SET_MSRS buffers before submission.
 */
bool pkvm_msr_allowed(uint32_t index);

/*
 * Removes all non-allowed entries from @msrs in place and updates nmsrs.
 */
void pkvm_filter_msr_buf(struct kvm_msrs *msrs);

/*
 * pKVM ptdev registration (must happen before the first KVM_RUN, i.e.
 * before the hypervisor finalizes the protected VM).
 */
/* crosvm: PROTECTED_VM_PTDEV_MMIO_MAX_RANGES */
#define PKVM_PTDEV_MMIO_MAX_RANGES  16

int pkvm_guest_register_ptdev(uint16_t host_segment, uint16_t host_bdf,
                              uint16_t guest_segment, uint16_t guest_bdf);

int pkvm_guest_set_ptdev_mmio_metadata(uint16_t segment, uint16_t bdf,
                                       struct kvm_protected_vm_ptdev_mmio_range *ranges,
                                       uint16_t nr_ranges);

#endif /* TARGET_I386_PKVM_H */
