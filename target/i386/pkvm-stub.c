/*
 * Stubs for pKVM protected guest support, used when KVM is not available.
 */

#include "qemu/osdep.h"
#include "pkvm.h"

bool pkvm_enabled(void)
{
    return false;
}

void pkvm_direct_boot_load_kernel(void)
{
}

void pkvm_direct_boot_setup_vcpu(void)
{
}

void pkvm_filter_msr_buf(struct kvm_msrs *msrs)
{
}

bool pkvm_msr_allowed(uint32_t index)
{
    return false;
}

int pkvm_guest_register_ptdev(uint16_t host_segment, uint16_t host_bdf,
                              uint16_t guest_segment, uint16_t guest_bdf)
{
    return -ENOTSUP;
}

int pkvm_guest_set_ptdev_mmio_metadata(
    uint16_t segment, uint16_t bdf,
    struct kvm_protected_vm_ptdev_mmio_range *ranges, uint16_t nr_ranges)
{
    return -ENOTSUP;
}

int pkvm_vfio_allocate_bars(PCIDevice *pdev)
{
    return -ENOTSUP;
}
