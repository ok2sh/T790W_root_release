#ifndef TARGET_H
#define TARGET_H

#define TARGET_MODEL "T790W"
#define TARGET_FINGERPRINT "T790W"
#define TARGET_KERNEL_RELEASE "4.19.157-perf+"

#define TARGET_ROOT_METHOD TARGET_ROOT_METHOD_ADDR_LIMIT

#define TARGET_USER_DS 0x0000007fffffffffULL
#define TARGET_TASK_STRIDE 0xf00
#define TARGET_TASK_ADDR_LIMIT 0x40
#define TARGET_TASK_STATE 0x58
#define TARGET_TASK_REAL_CRED 0x818
#define TARGET_TASK_CRED 0x820
#define TARGET_TASK_COMM 0x828
#define TARGET_TASK_TASKS 0x570
#define TARGET_TASK_PID 0x670
#define TARGET_TASK_TGID 0x674
#define TARGET_TASK_GROUP_LEADER 0x6b0
#define TARGET_TASK_CPU_CONTEXT 0xb30
#define TARGET_TASK_FPSIMD 0xbb0

/* 4.19 SELinux keeps the SID in cred->security, so SEC_SID is unused. */
#define TARGET_TASK_SECURITY 0
#define TARGET_TASK_FAKE_SEC 0
#define TARGET_CRED_SECURITY 0x78
#define TARGET_QSEE_CONTEXT ""
#define TARGET_CRED_IDS 0x04
#define TARGET_CRED_CAPS 0x30
#define TARGET_CAP_LAST_CAP 37

/*
 * Symbols and gadgets from vmlinux-4.19.157-7D6J.elf, base 0xffffff8008080000:
 *   selinux_state            0xffffff800aaff000
 *   __switch_to bl cpu_switch_to, return 0xffffff80080881e8
 *   store gadget             0xffffff80084b4340
 *   switch-return gadget     0xffffff800818e098
 * avc_denied reads enforcing at selinux_state+1.
 */
#define TARGET_KERNEL_TEXT_VA 0xffffff8008080000ULL
#define TARGET_SELINUX_STATE_OFF 0x2a7f000ULL
#define TARGET_SELINUX_WORD 0x01000000U
#define TARGET_SWITCH_CONTINUATION_OFF 0x81e8ULL
#define TARGET_GADGET_STORE_OFF 0x434340ULL
#define TARGET_GADGET_SWITCH_RETURN_OFF 0x10e098ULL

#endif
