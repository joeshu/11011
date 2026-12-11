// MachMock.h —— mach 线程/vm 接口（仅 -fsyntax-only）
#pragma once
#include "MockIOS.h"

typedef int kern_return_t;
typedef unsigned int mach_port_t;
typedef mach_port_t mach_task_t;
typedef mach_port_t task_t;
typedef mach_port_t thread_t;
typedef thread_t *thread_act_array_t;
typedef unsigned int mach_msg_type_number_t;
typedef uintptr_t vm_address_t;
typedef uintptr_t vm_size_t;
typedef uintptr_t vm_offset_t;
typedef int boolean_t;
typedef unsigned int *thread_state_t;
typedef int thread_state_flavor_t;

#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define MACH_PORT_NULL 0

#define VM_PROT_NONE  0x00
#define VM_PROT_READ  0x01
#define VM_PROT_WRITE 0x02
#define VM_PROT_EXECUTE 0x04
#define VM_PROT_COPY  0x10

task_t mach_task_self(void);
kern_return_t vm_protect(task_t target_task, vm_address_t address, vm_size_t size,
                         boolean_t set_maximum, int new_protection);
kern_return_t vm_read_overwrite(task_t target_task, vm_address_t address, vm_size_t size,
                                vm_address_t data, vm_size_t *outsize);
kern_return_t vm_deallocate(task_t target_task, vm_address_t address, vm_size_t size);
kern_return_t mach_port_deallocate(task_t task, mach_port_t name);
kern_return_t task_threads(task_t target_task, thread_act_array_t *act_list,
                           mach_msg_type_number_t *act_listCnt);
kern_return_t thread_get_state(thread_t target_act, thread_state_flavor_t flavor,
                               thread_state_t state, mach_msg_type_number_t *stateCnt);
kern_return_t thread_set_state(thread_t target_act, thread_state_flavor_t flavor,
                               thread_state_t state, mach_msg_type_number_t stateCnt);
kern_return_t task_set_exception_ports(task_t task, int exception_mask,
                                       mach_port_t new_port, int behavior, int new_flavor);

// ---- arm64 线程状态 ----
typedef struct {
    uint64_t __x[29];
    uint64_t __fp;
    uint64_t __lr;
    uint64_t __sp;
    uint64_t __pc;
    uint32_t __cpsr;
    uint32_t __pad;
} arm_thread_state64_t;

#define ARM_THREAD_STATE64 6
#define ARM_THREAD_STATE64_COUNT \
    ((mach_msg_type_number_t)(sizeof(arm_thread_state64_t) / sizeof(unsigned int)))

static inline uint64_t arm_thread_state64_get_pc(arm_thread_state64_t s) { return s.__pc; }
static inline void arm_thread_state64_set_pc(arm_thread_state64_t *s, uint64_t pc) { s->__pc = pc; }
