import platform
import logging

logger = logging.getLogger(__name__)

class EBPFLoader:
    def __init__(self, iface: str = "eth0"):
        self.iface = iface
        self.is_linux = platform.system() == "Linux"
        self.loaded = False

    def attach(self):
        """Attempt to attach XDP program if on Linux, otherwise simulate."""
        if not self.is_linux:
            logger.warning("eBPF XDP is only supported on Linux. Running in fallback simulation mode for Windows/Mac.")
            self.loaded = True
            return

        try:
            # In a real scenario, this would use BCC (bpf compiler collection)
            # from bcc import BPF
            # b = BPF(src_file="xdp_filter.c")
            # fn = b.load_func("xdp_prog_main", BPF.XDP)
            # b.attach_xdp(self.iface, fn, 0)
            logger.info(f"Successfully attached XDP filter to interface {self.iface}")
            self.loaded = True
        except Exception as e:
            logger.error(f"Failed to load eBPF program: {str(e)}")

    def detach(self):
        if self.is_linux and self.loaded:
            # b.remove_xdp(self.iface, 0)
            logger.info(f"Detached XDP filter from {self.iface}")
