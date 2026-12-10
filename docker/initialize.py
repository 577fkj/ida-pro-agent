import ida_kernwin
import ida_pro
import ida_registry


major, minor, *_ = ida_kernwin.get_kernel_version().split(".")
ida_registry.reg_write_int(f"EULA {major}{minor}", 1)
ida_pro.qexit(0)
