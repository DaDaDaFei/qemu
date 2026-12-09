/*
 * QEMU pKVM-IA protected guest support (ProtectedWithoutFirmware)
 *
 * Copyright (c) 2026 pKVM-IA project
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include <linux/kvm.h>

#include "cpu.h"
#include "pkvm.h"

#include "hw/boards.h"
#include "hw/core/cpu.h"
#include "hw/i386/x86.h"
#include "hw/i386/e820_memory_layout.h"
#include "sysemu/kvm.h"
#include "exec/address-spaces.h"
#include "qom/object_interfaces.h"

/* ---------------------------------------------------------------------- */
/* Guest RAM boot layout (mirrors crosvm x86_64 layout)                    */
/* ---------------------------------------------------------------------- */

#define PKVM_BOOT_GDT_OFFSET        0x1500
/* One 8-byte gate right after the 6-entry GDT (48 bytes). */
#define PKVM_BOOT_IDT_OFFSET        0x1530
#define PKVM_BOOT_STACK_POINTER     0x8000
#define PKVM_BOOT_PML4_ADDR         0x9000
#define PKVM_BOOT_PDPTE_ADDR        0xa000
#define PKVM_BOOT_PDE_ADDR          0xb000
#define PKVM_BOOT_REAL_ADDR         0x10000
#define PKVM_BOOT_CMDLINE_ADDR      0x20000
/*
 * The protected-mode kernel is loaded 2MiB-aligned, matching the
 * kernel's native kernel_alignment (CONFIG_PHYSICAL_ALIGN).  The
 * decompressor then moves the expanded image to LOAD_PHYSICAL_ADDR
 * (16MiB) either way.
 */
#define PKVM_BOOT_PROT_ADDR         0x200000
#define PKVM_KERNEL_64BIT_ENTRY     0x200

/* boot_params (zero page) field offsets, per the x86 Linux boot protocol */
#define PKVM_BP_E820_ENTRIES_OFF    0x1e8
#define PKVM_BP_SETUP_HDR_OFF       0x1f1
#define PKVM_BP_SYSSIZE_OFF         0x1f4
#define PKVM_BP_HDR_END(image)      (0x202 + (image)[0x201])
#define PKVM_BP_E820_TABLE_OFF      0x2d0
#define PKVM_BP_E820_MAX_ENTRIES    128
#define PKVM_BP_EXT_RAMDISK_IMAGE   0x0c0
#define PKVM_BP_EXT_RAMDISK_SIZE    0x0c4
#define PKVM_BP_TYPE_OF_LOADER      0x210
#define PKVM_BP_CMD_LINE_PTR        0x228
#define PKVM_BP_CMDLINE_SIZE_OFF    0x238
#define PKVM_BP_RAMDISK_IMAGE       0x218
#define PKVM_BP_RAMDISK_SIZE        0x21c
#define PKVM_BP_XLOADFLAGS          0x236
#define PKVM_BP_ACPI_RSDP_ADDR      0x070

#define XLF_KERNEL_64               0x1

/* Minimal ACPI tables live in the E820-reserved [0xc0000, 0x100000) window
 * (no option ROM is loaded for direct boot, so the area is plain RAM). */
#define PKVM_ACPI_RSDP_ADDR         0xc0000
#define PKVM_ACPI_XSDT_ADDR         0xc0100
#define PKVM_ACPI_MADT_ADDR         0xc0200

/* ---------------------------------------------------------------------- */
/* pKVM state                                                              */
/* ---------------------------------------------------------------------- */

static struct {
    bool loaded;
    uint64_t kernel_entry;
    uint64_t boot_params_addr;
} pkvm_boot;

bool pkvm_enabled(void)
{
    MachineState *ms = current_machine;

    return ms && ms->cgs && object_dynamic_cast(OBJECT(ms->cgs), TYPE_PKVM_GUEST);
}

/* ---------------------------------------------------------------------- */
/* KVM_CAP_X86_PROTECTED_VM helpers                                        */
/* ---------------------------------------------------------------------- */

static int pkvm_vm_enable_cap(KVMState *s, uint64_t cap, uint64_t flags,
                              uint64_t arg0)
{
    struct kvm_enable_cap enable_cap = {
        .cap = cap,
        .flags = flags,
        .args[0] = arg0,
    };

    return kvm_vm_ioctl(s, KVM_ENABLE_CAP, &enable_cap);
}

/* ---------------------------------------------------------------------- */
/* QOM: pkvm-guest                                                         */
/* ---------------------------------------------------------------------- */

static int pkvm_guest_kvm_type(X86ConfidentialGuest *cg)
{
    return KVM_X86_PKVM_PROTECTED_VM;
}

static int pkvm_guest_kvm_init(ConfidentialGuestSupport *cgs, Error **errp)
{
    PkvmGuest *pkvm = PKVM_GUEST(cgs);
    struct kvm_protected_vm_info info = {};
    MachineState *ms = current_machine;
    int ret;

    /*
     * Direct boot loads the kernel straight into guest RAM; without
     * -kernel there is no firmware to fall back to and the VM would
     * sit idle.  Fail fast instead.
     */
    if (!ms->kernel_filename) {
        error_setg(errp, "pKVM: -kernel is required for direct boot");
        return -EINVAL;
    }

    /*
     * Query the protected VM firmware info.  This doubles as a check
     * that the host kernel (pKVM-IA) really supports the
     * KVM_CAP_X86_PROTECTED_VM capability.
     */
    ret = pkvm_vm_enable_cap(kvm_state, KVM_CAP_X86_PROTECTED_VM,
                             KVM_CAP_X86_PROTECTED_VM_FLAGS_INFO,
                             (uint64_t)(uintptr_t)&info);
    if (ret < 0) {
        error_setg(errp,
                   "pKVM: KVM_CAP_X86_PROTECTED_VM (FLAGS_INFO) failed: %s",
                   strerror(-ret));
        return ret;
    }

    /*
     * ProtectedWithoutFirmware: no pvmfw handoff is performed and no
     * firmware GPA is programmed unless explicitly requested.
     */
    if (pkvm->firmware_gpa != 0) {
        ret = pkvm_vm_enable_cap(kvm_state, KVM_CAP_X86_PROTECTED_VM,
                                 KVM_CAP_X86_PROTECTED_VM_FLAGS_SET_FW_GPA,
                                 pkvm->firmware_gpa);
        if (ret < 0) {
            error_setg(errp,
                       "pKVM: KVM_CAP_X86_PROTECTED_VM (SET_FW_GPA) failed: %s",
                       strerror(-ret));
            return ret;
        }
    }

    cgs->ready = true;
    return 0;
}

static void pkvm_guest_instance_init(Object *obj)
{
    PkvmGuest *pkvm = PKVM_GUEST(obj);

    pkvm->firmware_gpa = 0;
    object_property_add_uint64_ptr(obj, "firmware-gpa",
                                   &pkvm->firmware_gpa,
                                   OBJ_PROP_FLAG_READWRITE);
}

static void pkvm_guest_class_init(ObjectClass *oc, void *data)
{
    ConfidentialGuestSupportClass *cgs_klass =
        CONFIDENTIAL_GUEST_SUPPORT_CLASS(oc);
    X86ConfidentialGuestClass *x86_klass = X86_CONFIDENTIAL_GUEST_CLASS(oc);

    cgs_klass->kvm_init = pkvm_guest_kvm_init;
    x86_klass->kvm_type = pkvm_guest_kvm_type;
}

static const TypeInfo pkvm_guest_info = {
    .parent = TYPE_X86_CONFIDENTIAL_GUEST,
    .name = TYPE_PKVM_GUEST,
    .instance_size = sizeof(PkvmGuest),
    .instance_init = pkvm_guest_instance_init,
    .class_init = pkvm_guest_class_init,
    .interfaces = (InterfaceInfo[]) {
        { TYPE_USER_CREATABLE },
        { }
    }
};

static void pkvm_register_types(void)
{
    type_register_static(&pkvm_guest_info);
}

type_init(pkvm_register_types);

/* ---------------------------------------------------------------------- */
/* MSR allow-list                                                          */
/* ---------------------------------------------------------------------- */

/*
 * Mirrors the pKVM hypervisor's pkvm_set_msr() policy.  Any MSR not on
 * this list is removed from KVM_SET_MSRS buffers before submission;
 * submitting it would fail the strict kvm_buf_set_msrs() contract.
 */
bool pkvm_msr_allowed(uint32_t index)
{
    /* MTRR variable/fixed ranges and MTRRdefType */
    if ((index >= 0x200 && index <= 0x26f) || index == 0x2ff) {
        return true;
    }

    switch (index) {
    case MSR_IA32_MISC_ENABLE:
    case MSR_STAR:
    case MSR_LSTAR:
    case MSR_CSTAR:
    case MSR_FMASK:
    case MSR_KERNELGSBASE:
        return true;
    default:
        return false;
    }
}

void pkvm_filter_msr_buf(struct kvm_msrs *msrs)
{
    unsigned int out = 0;
    unsigned int i;

    for (i = 0; i < msrs->nmsrs; i++) {
        if (pkvm_msr_allowed(msrs->entries[i].index)) {
            msrs->entries[out++] = msrs->entries[i];
        }
    }
    msrs->nmsrs = out;
}

/* ---------------------------------------------------------------------- */
/* Direct boot: E820 + boot_params                                         */
/* ---------------------------------------------------------------------- */

struct pkvm_e820_entry {
    uint64_t addr;
    uint64_t size;
    uint32_t type;
};

/*
 * Builds the guest-visible E820 map from QEMU's own e820 table,
 * splitting the legacy [0xA0000, 0x100000) hole out of RAM ranges
 * (mirrors crosvm's generate_e820_memory_map()).
 */
static int pkvm_build_e820(uint8_t *zero_page)
{
    struct e820_entry *table = NULL;
    int n = e820_get_table(&table);
    struct pkvm_e820_entry entries[2 * PKVM_BP_E820_MAX_ENTRIES];
    int nr = 0;
    int i, j;

    if (n < 0 || !table) {
        return -1;
    }

    for (i = 0; i < n; i++) {
        uint64_t start = table[i].address;
        uint64_t end = table[i].address + table[i].length;
        uint32_t type = table[i].type;

        bool overlaps = type == E820_RAM &&
                        start < 0x100000 && end > 0xa0000;

        if (!overlaps) {
            if (nr >= 2 * PKVM_BP_E820_MAX_ENTRIES) {
                error_report("pKVM boot: E820 staging overflow");
                return -1;
            }
            entries[nr].addr = start;
            entries[nr].size = end - start;
            entries[nr].type = type;
            nr++;
            continue;
        }

        /* The legacy-hole split below emits up to three entries. */
        if (nr + 3 > 2 * PKVM_BP_E820_MAX_ENTRIES) {
            error_report("pKVM boot: E820 staging overflow");
            return -1;
        }

        if (start < 0xa0000) {
            entries[nr].addr = start;
            entries[nr].size = 0xa0000 - start;
            entries[nr].type = E820_RAM;
            nr++;
        }
        entries[nr].addr = MAX(start, 0xa0000);
        entries[nr].size = MIN(end, 0x100000) - MAX(start, 0xa0000);
        entries[nr].type = E820_RESERVED;
        nr++;
        if (end > 0x100000) {
            entries[nr].addr = 0x100000;
            entries[nr].size = end - 0x100000;
            entries[nr].type = E820_RAM;
            nr++;
        }
    }

    /* insertion sort by start address */
    for (i = 1; i < nr; i++) {
        struct pkvm_e820_entry key = entries[i];
        j = i - 1;
        while (j >= 0 && entries[j].addr > key.addr) {
            entries[j + 1] = entries[j];
            j--;
        }
        entries[j + 1] = key;
    }

    /* overlap check */
    for (i = 0; i + 1 < nr; i++) {
        if (entries[i].addr + entries[i].size > entries[i + 1].addr) {
            error_report("pKVM boot: E820 overlap at %llx",
                         (unsigned long long)entries[i].addr);
            return -1;
        }
    }

    if (nr >= PKVM_BP_E820_MAX_ENTRIES) {
        error_report("pKVM boot: E820 table overflow (%d entries)", nr);
        return -1;
    }

    for (i = 0; i < nr; i++) {
        uint8_t *dst = zero_page + PKVM_BP_E820_TABLE_OFF + i * 20;

        /*
         * Explicit little-endian byte stores: entries are 20 bytes
         * apart, so odd entries are not 8-byte aligned and a struct
         * pointer store would be an unaligned (and endianness-implicit)
         * write.
         */
        stq_le_p(dst, entries[i].addr);
        stq_le_p(dst + 8, entries[i].size);
        stl_le_p(dst + 16, entries[i].type);
    }
    zero_page[PKVM_BP_E820_ENTRIES_OFF] = nr;

    info_report("pKVM E820: %d entries (RAM/RESERVED split of the "
                "0xa0000-0x100000 gap applied)", nr);

    return 0;
}

/*
 * GDT/IDT (mirrors crosvm regs.rs configure_segments_and_sregs):
 * NULL, NULL, 64-bit code, data, TSS, TSS base high dword.
 */
static void pkvm_write_gdt_and_idt(void)
{
    static const uint64_t pkvm_gdt_table[6] = {
        0x0000000000000000,          /* 0x00: null */
        0x0000000000000000,          /* 0x08: null */
        0x00af9b000000ffff,          /* 0x10: 64-bit code */
        0x00cf93000000ffff,          /* 0x18: data */
        0x00008f8b000000ffff,        /* 0x20: TSS */
        0x0000000000000000,          /* 0x28: TSS base high dword */
    };
    const uint64_t idt_zero = 0;
    MemTxResult ret;

    ret = address_space_write(&address_space_memory, PKVM_BOOT_GDT_OFFSET,
                              MEMTXATTRS_UNSPECIFIED,
                              pkvm_gdt_table, sizeof(pkvm_gdt_table));
    if (ret != MEMTX_OK) {
        error_report("pKVM boot: failed to write GDT");
        exit(1);
    }

    ret = address_space_write(&address_space_memory, PKVM_BOOT_IDT_OFFSET,
                              MEMTXATTRS_UNSPECIFIED, &idt_zero,
                              sizeof(idt_zero));
    if (ret != MEMTX_OK) {
        error_report("pKVM boot: failed to write IDT");
        exit(1);
    }
}

/*
 * Identity-mapped page tables for the first 4GiB (mirrors crosvm
 * regs.rs setup_page_tables): PML4@0x9000, PDPTE@0xa000,
 * four PDE tables @0xb000..0xefff, each 512 * 2MiB pages.
 */
static void pkvm_write_page_tables(void)
{
    const uint64_t PDE_FLAGS_TABLE_REFERENCE = 0x03; /* present | r/w */
    const uint64_t PDE_FLAGS_PAGE_MAPPING = 0x83;    /* present | r/w | 2MiB */
    uint64_t pml4[512] = {};
    uint64_t pdpte[512] = {};
    uint64_t pde[4 * 512];
    MemTxResult ret;
    int i, j;

    pml4[0] = PKVM_BOOT_PDPTE_ADDR | PDE_FLAGS_TABLE_REFERENCE;

    for (i = 0; i < 4; i++) {
        uint64_t pde_addr = PKVM_BOOT_PDE_ADDR + i * 0x1000;

        pdpte[i] = pde_addr | PDE_FLAGS_TABLE_REFERENCE;
        for (j = 0; j < 512; j++) {
            pde[i * 512 + j] =
                ((uint64_t)i << 30) | ((uint64_t)j << 21) |
                PDE_FLAGS_PAGE_MAPPING;
        }
    }

    ret = address_space_write(&address_space_memory, PKVM_BOOT_PML4_ADDR,
                              MEMTXATTRS_UNSPECIFIED, pml4, sizeof(pml4));
    if (ret != MEMTX_OK) {
        error_report("pKVM boot: failed to write PML4");
        exit(1);
    }
    ret = address_space_write(&address_space_memory, PKVM_BOOT_PDPTE_ADDR,
                              MEMTXATTRS_UNSPECIFIED, pdpte, sizeof(pdpte));
    if (ret != MEMTX_OK) {
        error_report("pKVM boot: failed to write PDPTE");
        exit(1);
    }
    ret = address_space_write(&address_space_memory, PKVM_BOOT_PDE_ADDR,
                              MEMTXATTRS_UNSPECIFIED, pde, sizeof(pde));
    if (ret != MEMTX_OK) {
        error_report("pKVM boot: failed to write PDEs");
        exit(1);
    }
}

static void pkvm_boot_ram_write(uint64_t addr, const void *buf,
                                size_t len, const char *what)
{
    MemTxResult ret = address_space_write(&address_space_memory, addr,
                                          MEMTXATTRS_UNSPECIFIED, buf, len);

    if (ret != MEMTX_OK) {
        error_report("pKVM boot: %s write failed at 0x%llx (MemTxResult %u)",
                     what, (unsigned long long)addr, ret);
        exit(1);
    }
}

/* ---------------------------------------------------------------------- */
/* Direct boot: minimal ACPI tables (RSDP/XSDT/MADT)                       */
/* ---------------------------------------------------------------------- */

static uint8_t acpi_checksum8(const uint8_t *data, size_t len)
{
    uint8_t sum = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        sum += data[i];
    }
    return sum;
}

static void acpi_init_sdt_header(uint8_t *sdt, const char *sig,
                                 uint32_t length, uint8_t revision,
                                 const char *oem_table_id)
{
    memcpy(sdt, sig, 4);
    stl_p(sdt + 4, length);
    sdt[8] = revision;
    memcpy(sdt + 10, "QEMU  ", 6);
    memcpy(sdt + 16, oem_table_id, 8);
    stl_p(sdt + 24, 1);                 /* OEM revision */
    memcpy(sdt + 28, "QEMU", 4);        /* creator ID */
    stl_p(sdt + 32, 1);                 /* creator revision */
}

/*
 * The pKVM guest kernel consumes the MADT to register the local APIC
 * address (register_lapic_address() builds the FIX_APIC_BASE fixmap);
 * without ACPI tables the boot panics in init_IRQ with a page fault on
 * the un-mapped APIC fixmap page.
 *
 * Layout (all inside the E820-reserved legacy window):
 *   RSDP @ 0xc0000, XSDT @ 0xc0100, MADT @ 0xc0200
 * and boot_params.acpi_rsdp_addr points at the RSDP so the kernel does
 * not have to scan the legacy BIOS area.
 */
static void pkvm_build_acpi_tables(uint8_t *zero_page)
{
    uint8_t rsdp[36] = { 0 };
    uint8_t xsdt[44] = { 0 };
    uint8_t madt[64] = { 0 };
    uint8_t check[8];

    /* MADT: header + local APIC addr/flags + one CPU + one IO APIC */
    acpi_init_sdt_header(madt, "APIC", sizeof(madt), 5, "QEMUMADT");
    stl_p(madt + 36, 0xfee00000);       /* local interrupt controller addr */
    stl_p(madt + 40, 1);                /* flags: PCAT_COMPAT */
    madt[44] = 0;                       /* type: Processor Local APIC */
    madt[45] = 8;                       /* length */
    madt[46] = 0;                       /* ACPI processor id */
    madt[47] = 0;                       /* APIC id */
    madt[48] = 1;                       /* flags: enabled */
    madt[52] = 1;                       /* type: I/O APIC */
    madt[53] = 12;                      /* length */
    madt[54] = 0;                       /* IO APIC id */
    madt[55] = 0;                       /* reserved */
    stl_p(madt + 56, 0xfec00000);       /* IO APIC address */
    stl_p(madt + 60, 0);                /* GSI base */
    madt[9] = (uint8_t)(0 - acpi_checksum8(madt, sizeof(madt)));

    /* XSDT: header + MADT pointer */
    acpi_init_sdt_header(xsdt, "XSDT", sizeof(xsdt), 1, "QEMUXSDT");
    stq_p(xsdt + 36, PKVM_ACPI_MADT_ADDR);
    xsdt[9] = (uint8_t)(0 - acpi_checksum8(xsdt, sizeof(xsdt)));

    /* RSDP v2 */
    memcpy(rsdp, "RSD PTR ", 8);
    memcpy(rsdp + 9, "QEMU  ", 6);
    rsdp[15] = 2;                       /* revision: ACPI 2.0+ */
    stl_p(rsdp + 16, 0);                /* RSDT addr (none) */
    stl_p(rsdp + 20, sizeof(rsdp));     /* length */
    stq_p(rsdp + 24, PKVM_ACPI_XSDT_ADDR);
    rsdp[8] = (uint8_t)(0 - acpi_checksum8(rsdp, 20));
    rsdp[32] = (uint8_t)(0 - acpi_checksum8(rsdp, sizeof(rsdp)));

    pkvm_boot_ram_write(PKVM_ACPI_RSDP_ADDR, rsdp, sizeof(rsdp), "RSDP");
    pkvm_boot_ram_write(PKVM_ACPI_XSDT_ADDR, xsdt, sizeof(xsdt), "XSDT");
    pkvm_boot_ram_write(PKVM_ACPI_MADT_ADDR, madt, sizeof(madt), "MADT");

    /* guard against a ROM overlay silently dropping the writes */
    address_space_read(&address_space_memory, PKVM_ACPI_RSDP_ADDR,
                       MEMTXATTRS_UNSPECIFIED, check, sizeof(check));
    if (memcmp(check, "RSD PTR ", 8) != 0) {
        error_report("pKVM boot: RSDP readback mismatch at 0x%x",
                     PKVM_ACPI_RSDP_ADDR);
        exit(1);
    }

    stq_p(zero_page + PKVM_BP_ACPI_RSDP_ADDR, PKVM_ACPI_RSDP_ADDR);

    info_report("pKVM boot: ACPI RSDP@0x%x XSDT@0x%x MADT@0x%x",
                PKVM_ACPI_RSDP_ADDR, PKVM_ACPI_XSDT_ADDR,
                PKVM_ACPI_MADT_ADDR);
}

void pkvm_direct_boot_load_kernel(void)
{
    MachineState *machine = MACHINE(current_machine);
    X86MachineState *x86ms = X86_MACHINE(machine);
    const char *kernel_filename = machine->kernel_filename;
    const char *initrd_filename = machine->initrd_filename;
    const char *kernel_cmdline = machine->kernel_cmdline;
    uint8_t *zero_page;
    uint8_t *image;
    gchar *image_data = NULL;
    gsize image_size, setup_size, prot_size;
    uint32_t setup_sects;
    uint32_t hdr_end;
    uint64_t initrd_addr = 0;
    gsize initrd_size = 0;
    gchar *initrd_data = NULL;

    if (!kernel_filename) {
        error_report("pKVM: -kernel is required for direct boot");
        exit(1);
    }

    /*
     * The MADT built by pkvm_build_acpi_tables() declares exactly one
     * CPU; refuse larger -smp instead of letting the guest silently
     * degrade to uniprocessor.
     */
    if (machine->smp.cpus != 1) {
        error_report("pKVM: only -smp 1 is supported (got %u)",
                     machine->smp.cpus);
        exit(1);
    }

    if (!g_file_get_contents(kernel_filename, &image_data, &image_size,
                             NULL)) {
        error_report("pKVM: could not load kernel '%s'", kernel_filename);
        exit(1);
    }
    image = (uint8_t *)image_data;

    /* bzImage header sanity: "HdrS" magic at 0x202 */
    if (image_size < 0x400 ||
        ldl_p(image + 0x202) != 0x53726448) {
        error_report("pKVM: kernel '%s' is not a bzImage (bad HdrS magic)",
                     kernel_filename);
        exit(1);
    }

    hdr_end = PKVM_BP_HDR_END(image);
    if (hdr_end > PKVM_BP_E820_TABLE_OFF || hdr_end <= PKVM_BP_SETUP_HDR_OFF) {
        error_report("pKVM: unexpected setup header end 0x%x", hdr_end);
        exit(1);
    }

    /*
     * Zero page: clear 4KiB, then copy only the valid setup_header
     * range [0x1f1, hdr_end).  The 0x1ef sentinel stays zero and the
     * E820 table area (0x2d0+) is left for pkvm_build_e820().
     */
    zero_page = g_malloc0(4096);
    memcpy(zero_page + PKVM_BP_SETUP_HDR_OFF,
           image + PKVM_BP_SETUP_HDR_OFF,
           hdr_end - PKVM_BP_SETUP_HDR_OFF);

    info_report("pKVM boot: zero_page=0x%x size=4096 hdr_end=0x%x",
                (uint32_t)PKVM_BOOT_REAL_ADDR, hdr_end);

    /* patch the setup header (mirrors crosvm configure_boot_params) */
    zero_page[PKVM_BP_TYPE_OF_LOADER] = 0xff;       /* unknown loader */
    stl_p(zero_page + PKVM_BP_CMD_LINE_PTR, PKVM_BOOT_CMDLINE_ADDR);
    /*
     * kernel_alignment is left at the kernel's native
     * CONFIG_PHYSICAL_ALIGN (2MiB): the image is loaded 2MiB-aligned
     * (PKVM_BOOT_PROT_ADDR), so the boot protocol invariant
     * "load address aligned to kernel_alignment" holds as declared.
     */

    /* E820 map */
    if (pkvm_build_e820(zero_page) < 0) {
        error_report("pKVM boot: failed to build E820 map");
        exit(1);
    }

    /* minimal ACPI tables (RSDP/XSDT/MADT) + acpi_rsdp_addr */
    pkvm_build_acpi_tables(zero_page);

    /* command line */
    if (strlen(kernel_cmdline) > 0) {
        gsize cmdline_len = strlen(kernel_cmdline) + 1;
        uint32_t cmdline_max;

        /*
         * The command line lives at PKVM_BOOT_CMDLINE_ADDR and the
         * minimal ACPI tables at PKVM_ACPI_RSDP_ADDR; refuse a
         * command line long enough to overrun the ACPI area (the
         * RSDP readback in pkvm_build_acpi_tables() has already
         * passed by this point, so an overflow would be silent).
         */
        if (cmdline_len > PKVM_ACPI_RSDP_ADDR - PKVM_BOOT_CMDLINE_ADDR) {
            error_report("pKVM: kernel command line too long (%zu, max %u)",
                         cmdline_len,
                         PKVM_ACPI_RSDP_ADDR - PKVM_BOOT_CMDLINE_ADDR);
            exit(1);
        }

        /*
         * Second cap: the kernel-declared cmdline_size (boot protocol
         * 2.06+, setup header offset 0x238).  Zero when the copied
         * setup header is too short to carry the field; otherwise the
         * kernel would silently truncate anything longer.
         */
        cmdline_max = ldl_p(zero_page + PKVM_BP_CMDLINE_SIZE_OFF);
        if (cmdline_max && cmdline_len > cmdline_max) {
            error_report("pKVM: kernel command line too long (%zu, "
                         "kernel cmdline_size max %u)",
                         cmdline_len, cmdline_max);
            exit(1);
        }
        pkvm_boot_ram_write(PKVM_BOOT_CMDLINE_ADDR,
                            kernel_cmdline, cmdline_len, "cmdline");
    }

    /*
     * Protected-mode kernel: strip the real-mode setup sectors and
     * load the remainder at 0x100000 (crosvm loads the whole bzImage
     * at kernel_start - setup_size, which is equivalent).
     */
    setup_sects = image[PKVM_BP_SETUP_HDR_OFF];
    if (setup_sects == 0) {
        setup_sects = 4;    /* per the Linux boot protocol */
    }
    setup_size = (setup_sects + 1) * 512;
    if (setup_size >= image_size) {
        error_report("pKVM: invalid bzImage setup size %zu", setup_size);
        exit(1);
    }

    /* syssize sanity (crosvm): setup_size + syssize * 16 <= file size */
    if (setup_size + (uint64_t)ldl_p(image + PKVM_BP_SYSSIZE_OFF) * 16 >
        image_size) {
        error_report("pKVM: bzImage syssize exceeds file size");
        exit(1);
    }

    /* pKVM enters the 64-bit entry point directly */
    if (!(ldl_p(zero_page + PKVM_BP_XLOADFLAGS) & XLF_KERNEL_64)) {
        error_report("pKVM: kernel lacks XLF_KERNEL_64, "
                     "64-bit entry point required");
        exit(1);
    }

    prot_size = image_size - setup_size;
    pkvm_boot_ram_write(PKVM_BOOT_PROT_ADDR, image + setup_size,
                        prot_size, "kernel");

    /* initrd */
    if (initrd_filename) {
        GError *gerr = NULL;
        uint64_t initrd_max;

        if (!g_file_get_contents(initrd_filename, &initrd_data,
                                 &initrd_size, &gerr)) {
            error_report("pKVM: could not load initrd '%s': %s",
                         initrd_filename, gerr->message);
            exit(1);
        }

        initrd_max = x86ms->below_4g_mem_size - 0x100000;
        if (initrd_size >= initrd_max) {
            error_report("pKVM: initrd too large (%zu, max %llu)",
                         initrd_size, (unsigned long long)initrd_max);
            exit(1);
        }
        initrd_addr = (initrd_max - initrd_size) & ~4095ull;

        /*
         * Refuse an initrd that would overlap the protected-mode
         * kernel (or anything below it: GDT, page tables, boot
         * params and the command line all live under 0x100000).
         */
        if (initrd_addr < PKVM_BOOT_PROT_ADDR + prot_size) {
            error_report("pKVM: initrd at 0x%llx overlaps the kernel image",
                         (unsigned long long)initrd_addr);
            exit(1);
        }

        pkvm_boot_ram_write(initrd_addr, initrd_data, initrd_size,
                            "initrd");

        stl_p(zero_page + PKVM_BP_RAMDISK_IMAGE, initrd_addr & 0xffffffff);
        stl_p(zero_page + PKVM_BP_RAMDISK_SIZE,
              (uint32_t)(initrd_size & 0xffffffff));
        stl_p(zero_page + PKVM_BP_EXT_RAMDISK_IMAGE, initrd_addr >> 32);
        stl_p(zero_page + PKVM_BP_EXT_RAMDISK_SIZE,
              (uint32_t)(initrd_size >> 32));

        info_report("pKVM boot: initrd at 0x%llx size %llu",
                    (unsigned long long)initrd_addr,
                    (unsigned long long)initrd_size);
    }

    /* write the zero page last */
    pkvm_boot_ram_write(PKVM_BOOT_REAL_ADDR, zero_page, 4096,
                        "boot_params");

    /* GDT/IDT and identity page tables */
    pkvm_write_gdt_and_idt();
    pkvm_write_page_tables();

    pkvm_boot.loaded = true;
    pkvm_boot.kernel_entry = PKVM_BOOT_PROT_ADDR + PKVM_KERNEL_64BIT_ENTRY;
    pkvm_boot.boot_params_addr = PKVM_BOOT_REAL_ADDR;

    info_report("pKVM boot: kernel entry 0x%llx boot_params 0x%llx",
                (unsigned long long)pkvm_boot.kernel_entry,
                (unsigned long long)pkvm_boot.boot_params_addr);

    g_free(zero_page);
    g_free(image_data);
    g_free(initrd_data);

    /*
     * The CPUs were reset before the image was loaded (pc_cpus_init
     * runs before pc_memory_init); re-reset the BSP so that the reset
     * hook applies the direct-entry register state.
     */
    cpu_reset(first_cpu);
}

void pkvm_direct_boot_setup_vcpu(void)
{
    X86CPU *cpu = X86_CPU(first_cpu);
    CPUX86State *env = &cpu->env;

    if (!pkvm_boot.loaded) {
        return;
    }

    /* long mode, paging on, PAE, identity tables */
    cpu_x86_update_cr0(env, CR0_PE_MASK | CR0_PG_MASK);
    env->cr[3] = PKVM_BOOT_PML4_ADDR;
    cpu_x86_update_cr4(env, CR4_PAE_MASK);
    env->efer = MSR_EFER_LME | MSR_EFER_LMA;

    env->gdt.base = PKVM_BOOT_GDT_OFFSET;
    env->gdt.limit = 6 * 8 - 1;
    env->idt.base = PKVM_BOOT_IDT_OFFSET;
    env->idt.limit = sizeof(uint64_t) - 1;

    cpu_x86_load_seg_cache(env, R_CS, 0x10, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_CS_MASK |
                           DESC_R_MASK | DESC_A_MASK |
                           DESC_L_MASK | DESC_G_MASK);
    cpu_x86_load_seg_cache(env, R_DS, 0x18, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_W_MASK |
                           DESC_A_MASK | DESC_B_MASK | DESC_G_MASK);
    cpu_x86_load_seg_cache(env, R_ES, 0x18, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_W_MASK |
                           DESC_A_MASK | DESC_B_MASK | DESC_G_MASK);
    cpu_x86_load_seg_cache(env, R_SS, 0x18, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_W_MASK |
                           DESC_A_MASK | DESC_B_MASK | DESC_G_MASK);
    cpu_x86_load_seg_cache(env, R_FS, 0x18, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_W_MASK |
                           DESC_A_MASK | DESC_B_MASK | DESC_G_MASK);
    cpu_x86_load_seg_cache(env, R_GS, 0x18, 0, 0xffffffff,
                           DESC_P_MASK | DESC_S_MASK | DESC_W_MASK |
                           DESC_A_MASK | DESC_B_MASK | DESC_G_MASK);

    env->tr.selector = 0x20;
    env->tr.base = 0;
    env->tr.limit = 0xffffffff;
    env->tr.flags = DESC_P_MASK | (11 << DESC_TYPE_SHIFT) | DESC_G_MASK;

    env->regs[R_ESP] = PKVM_BOOT_STACK_POINTER;
    env->regs[R_ESI] = pkvm_boot.boot_params_addr;
    env->regs[R_EDI] = 0;
    env->regs[R_EBP] = 0;
    env->regs[R_EBX] = 0;
    env->regs[R_EDX] = 0;
    env->eip = pkvm_boot.kernel_entry;

    info_report("pKVM boot: BSP set up for direct 64-bit entry "
                "(rip=0x%llx rsp=0x%x rsi=0x%llx)",
                (unsigned long long)env->eip,
                (uint32_t)env->regs[R_ESP],
                (unsigned long long)env->regs[R_ESI]);
}

/* ---------------------------------------------------------------------- */
/* pKVM ptdev registration (VFIO passthrough)                              */
/* ---------------------------------------------------------------------- */

int pkvm_guest_register_ptdev(uint16_t host_segment, uint16_t host_bdf,
                              uint16_t guest_segment, uint16_t guest_bdf)
{
    struct kvm_protected_vm_ptdev_pci_id pci_id = {
        .version = KVM_PROTECTED_VM_PTDEV_PCI_ID_VERSION,
        .flags = 0,
        .host_segment = host_segment,
        .host_bdf = host_bdf,
        .guest_segment = guest_segment,
        .guest_bdf = guest_bdf,
    };

    return pkvm_vm_enable_cap(kvm_state, KVM_CAP_X86_PROTECTED_VM,
                              KVM_CAP_X86_PROTECTED_VM_FLAGS_SET_PTDEV_PCI_ID,
                              (uint64_t)(uintptr_t)&pci_id);
}

/* PKVM_PTDEV_MMIO_MAX_RANGES lives in pkvm.h (shared with hw/vfio) */

int pkvm_guest_set_ptdev_mmio_metadata(
    uint16_t segment, uint16_t bdf,
    struct kvm_protected_vm_ptdev_mmio_range *ranges, uint16_t nr_ranges)
{
    struct kvm_protected_vm_ptdev_mmio_metadata metadata = {
        .segment = segment,
        .bdf = bdf,
        .nr_ranges = nr_ranges,
        .generation = 1,
        .flags = 0,
        .ranges = (uint64_t)(uintptr_t)ranges,
    };

    if (nr_ranges == 0) {
        return -EINVAL;
    }
    if (nr_ranges > PKVM_PTDEV_MMIO_MAX_RANGES) {
        return -E2BIG;
    }

    return pkvm_vm_enable_cap(kvm_state, KVM_CAP_X86_PROTECTED_VM,
                              KVM_CAP_X86_PROTECTED_VM_FLAGS_SET_PTDEV_MMIO_METADATA,
                              (uint64_t)(uintptr_t)&metadata);
}
