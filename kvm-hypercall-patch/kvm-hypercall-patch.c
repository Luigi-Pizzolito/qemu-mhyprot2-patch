/*
 * Makes guest hypercalls (vmcall / vmmcall) raise #UD, as they do on real
 * hardware, instead of being emulated by KVM.
 *
 * mhyprot2 probes for virtualisation by running vmcall from kernel mode. On
 * bare metal that faults with #UD unless the CPU is in VMX root operation;
 * KVM happily emulates it. Redirecting KVM's kvm_emulate_hypercall() to a stub
 * that queues #UD makes the probe behave like bare metal.
 *
 * Mechanism: an ftrace filter on kvm_emulate_hypercall() whose handler swaps
 * the traced instruction pointer for our stub (FTRACE_OPS_FL_SAVE_REGS +
 * FTRACE_OPS_FL_IPMODIFY). The x86 trampoline copies regs->ip back into the
 * return slot after the handler runs, so the caller executes hypercall_ud()
 * instead of KVM's handler.
 *
 * Derived from https://lists.nongnu.org/archive/html/qemu-devel/2025-07/msg05044.html
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kvm_host.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <asm/kvm.h>		/* UD_VECTOR */

/*
 * kvm.ko exports this, but since Linux 7.x the prototype is no longer shipped
 * in the installed headers (KVM moved its internal API out of what modules can
 * see), so out-of-tree users have to declare it. The signature matches what
 * kvm 7.3 exports.
 */
void kvm_queue_exception(struct kvm_vcpu *vcpu, unsigned int nr);

/*
 * Stand-in for kvm_emulate_hypercall(struct kvm_vcpu *vcpu): same argument,
 * same "1 = keep running the guest" return value, but it injects #UD.
 */
static int hypercall_ud(struct kvm_vcpu *vcpu)
{
	kvm_queue_exception(vcpu, UD_VECTOR);
	return 1;
}

static void notrace hypercall_hook(unsigned long ip, unsigned long parent_ip,
				   struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
	struct pt_regs *regs = ftrace_get_regs(fregs);

	if (!regs)			/* only filled in with FL_SAVE_REGS */
		return;

#ifdef ftrace_regs_set_instruction_pointer
	ftrace_regs_set_instruction_pointer(fregs, (unsigned long)hypercall_ud);
#else
	regs->ip = (unsigned long)hypercall_ud;
#endif
}

static struct ftrace_ops hypercall_ops = {
	.func = hypercall_hook,
	.flags = FTRACE_OPS_FL_SAVE_REGS |
		 FTRACE_OPS_FL_IPMODIFY,
};

/* Looked up with a kprobe: kvm_emulate_hypercall has no exported prototype. */
static struct kprobe kp_hypercall = {
	.symbol_name = "kvm_emulate_hypercall",
};

static unsigned long hypercall_addr;

static int __init hypercall_ud_init(void)
{
	int ret;

	printk(KERN_INFO "Registering hypercall ud hook\n");

	ret = register_kprobe(&kp_hypercall);
	if (ret < 0) {
		printk(KERN_ERR "hypercall ud hook: could not find kvm_emulate_hypercall (%d)\n", ret);
		return ret;
	}
	hypercall_addr = (unsigned long)kp_hypercall.addr;
	unregister_kprobe(&kp_hypercall);

	ret = ftrace_set_filter_ip(&hypercall_ops, hypercall_addr, 0, 0);
	if (ret) {
		printk(KERN_ERR "hypercall ud hook: ftrace filter failed (%d)\n", ret);
		return ret;
	}

	ret = register_ftrace_function(&hypercall_ops);
	if (ret) {
		printk(KERN_ERR "hypercall ud hook: ftrace register failed (%d)\n", ret);
		ftrace_set_filter_ip(&hypercall_ops, hypercall_addr, 1, 0);
		return ret;
	}

	printk(KERN_INFO "hypercall ud hook: vmcall/vmmcall now raise #UD\n");
	return 0;
}

static void __exit hypercall_ud_exit(void)
{
	printk(KERN_INFO "Unregistering hypercall ud hook\n");

	unregister_ftrace_function(&hypercall_ops);
	ftrace_set_filter_ip(&hypercall_ops, hypercall_addr, 1, 0);
	ftrace_free_filter(&hypercall_ops);
}

module_init(hypercall_ud_init);
module_exit(hypercall_ud_exit);

MODULE_LICENSE("GPL");
MODULE_IMPORT_NS("KVM_AMD");
MODULE_IMPORT_NS("KVM_INTEL");
MODULE_AUTHOR("Pantae");
MODULE_DESCRIPTION("Patch hypercall (vmmcall or vmcall) to raise UD");
