import idc
import idautils
import ida_ua
import ida_funcs

REG_EAX = 0  # Register ID for EAX in IDA's internal enum

def is_syscall_insn(ea):
    return idc.print_insn_mnem(ea).lower() == "syscall"

def get_syscall_value(ea):
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) == 0:
        return None

    mnem = idc.print_insn_mnem(ea).lower()
    if mnem == "mov":
        op1, op2 = insn.ops[0], insn.ops[1]
        if op1.type == ida_ua.o_reg and op1.reg == REG_EAX:
            if op2.type == ida_ua.o_imm:
                return op2.value
    return None

def find_syscall_number(start_ea, end_ea):
    ea = start_ea
    while ea < end_ea:
        syscall_val = get_syscall_value(ea)
        if syscall_val is not None:
            next_ea = idc.next_head(ea, end_ea)
            for _ in range(5):
                if is_syscall_insn(next_ea):
                    return syscall_val
                next_ea = idc.next_head(next_ea, end_ea)
        ea = idc.next_head(ea, end_ea)
    return None

def main():
    results = []
    for func_ea in idautils.Functions():
        name = idc.get_func_name(func_ea)
        if name.startswith("Zw") or name.startswith("Nt"):
            end_ea = idc.get_func_attr(func_ea, idc.FUNCATTR_END)
            syscall_id = find_syscall_number(func_ea, end_ea)
            if syscall_id is not None:
                results.append((name, syscall_id))

    for name, syscall_id in sorted(results, key=lambda x: x[1]):
        print(f"{name:40s} : 0x{syscall_id:03x}")

main()
