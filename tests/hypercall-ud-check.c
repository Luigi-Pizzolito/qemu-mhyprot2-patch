/*
 * Checks whether kvm-hypercall-patch is actually installed.
 *
 * Runs a three-instruction guest: a hypercall (vmmcall on AMD, vmcall on Intel)
 * followed by hlt.
 *
 *   hook active  -> KVM injects #UD, the guest has no IDT, so it triple faults
 *                   -> KVM_EXIT_SHUTDOWN
 *   hook missing -> KVM emulates the hypercall, the guest reaches hlt
 *                   -> KVM_EXIT_HLT
 *
 * dmesg only proves the module registered its ftrace hook; this proves the hook
 * really intercepts guest hypercalls. Needs read/write access to /dev/kvm, not
 * root. Build with:
 *
 *   cc -O2 -o /tmp/hypercall-ud-check tests/hypercall-ud-check.c
 *   /tmp/hypercall-ud-check
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <linux/kvm.h>

#define MEM_SIZE 0x1000

static void die(const char *what)
{
	fprintf(stderr, "error: %s: %s\n", what, strerror(errno));
	exit(2);
}

static int guest_vendor_is_intel(void)
{
	char line[256];
	FILE *f = fopen("/proc/cpuinfo", "r");

	if (!f)
		die("open /proc/cpuinfo");
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "vendor_id", 9) == 0) {
			fclose(f);
			return strstr(line, "GenuineIntel") != NULL;
		}
	}
	fclose(f);
	die("no vendor_id in /proc/cpuinfo");
	return 0;
}

static const char *exit_name(int reason)
{
	switch (reason) {
	case KVM_EXIT_HLT:		return "KVM_EXIT_HLT";
	case KVM_EXIT_SHUTDOWN:	return "KVM_EXIT_SHUTDOWN";
	case KVM_EXIT_INTERNAL_ERROR:	return "KVM_EXIT_INTERNAL_ERROR";
	case KVM_EXIT_FAIL_ENTRY:	return "KVM_EXIT_FAIL_ENTRY";
	default:			return "other";
	}
}

int main(void)
{
	int kvm_fd, vm_fd, vcpu_fd;
	int intel = guest_vendor_is_intel();
	struct kvm_userspace_memory_region region;
	struct kvm_segment *seg;
	struct kvm_sregs sregs;
	struct kvm_run *run;
	unsigned char *code;
	void *mem;
	size_t run_size;
	int reason;

	kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (kvm_fd < 0)
		die("open /dev/kvm (are you in the kvm group?)");

	vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
	if (vm_fd < 0)
		die("KVM_CREATE_VM");

	run_size = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
	if (run_size == (size_t)-1)
		die("KVM_GET_VCPU_MMAP_SIZE");

	mem = mmap(NULL, MEM_SIZE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		die("mmap guest memory");

	region.slot = 0;
	region.flags = 0;
	region.guest_phys_addr = 0;
	region.memory_size = MEM_SIZE;
	region.userspace_addr = (unsigned long)mem;
	if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
		die("KVM_SET_USER_MEMORY_REGION");

	vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
	if (vcpu_fd < 0)
		die("KVM_CREATE_VCPU");

	run = mmap(NULL, run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
	if (run == MAP_FAILED)
		die("mmap vcpu run page");

	/* 32-bit protected mode, flat segments, and deliberately no IDT. */
	if (ioctl(vcpu_fd, KVM_GET_SREGS, &sregs) < 0)
		die("KVM_GET_SREGS");
	sregs.cr0 = 1;			/* CR0.PE, paging disabled */
	sregs.cr4 = 0;
	sregs.efer = 0;
	sregs.gdt.base = 0;
	sregs.gdt.limit = 0;
	sregs.idt.base = 0;
	sregs.idt.limit = 0;		/* any injected exception triple faults */

	struct kvm_segment *segs[] = { &sregs.cs, &sregs.ds, &sregs.es,
				       &sregs.fs, &sregs.gs, &sregs.ss };

	for (size_t i = 0; i < sizeof(segs) / sizeof(segs[0]); i++) {
		seg = segs[i];
		seg->selector = seg == &sregs.cs ? 0x08 : 0x10;
		seg->base = 0;
		seg->limit = 0xffffffff;
		seg->type = (seg == &sregs.cs) ? 0xa : 0x2;	/* execute / read-write */
		seg->present = 1;
		seg->dpl = 0;
		seg->db = 1;
		seg->s = 1;
		seg->l = 0;
		seg->g = 1;
		seg->avl = 0;
		seg->unusable = 0;
	}
	if (ioctl(vcpu_fd, KVM_SET_SREGS, &sregs) < 0)
		die("KVM_SET_SREGS");

	/* mov $0x400400,%eax ; vmmcall|vmcall ; hlt */
	code = mem;
	code[0] = 0xb8;
	code[1] = 0x40; code[2] = 0x04; code[3] = 0x40; code[4] = 0x00;
	code[5] = 0x0f; code[6] = 0x01;
	code[7] = intel ? 0xc1 : 0xd9;
	code[8] = 0xf4;

	if (ioctl(vcpu_fd, KVM_SET_REGS, &(struct kvm_regs){ .rip = 0 }) < 0)
		die("KVM_SET_REGS");

	if (ioctl(vcpu_fd, KVM_RUN, 0) < 0)
		die("KVM_RUN");

	reason = run->exit_reason;

	printf("guest ran %s, exit reason %d (%s)\n",
	       intel ? "vmcall" : "vmmcall", reason, exit_name(reason));

	if (reason == KVM_EXIT_SHUTDOWN) {
		printf("PASS: the hypercall raised #UD and the guest triple faulted, hook is active\n");
		return 0;
	}
	if (reason == KVM_EXIT_HLT) {
		printf("FAIL: KVM emulated the hypercall, hook is not active\n");
		return 1;
	}
	printf("INCONCLUSIVE: unexpected exit reason\n");
	return 3;
}
