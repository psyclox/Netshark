
import pyfiglet
from colorama import Fore, Style, init

init(autoreset=True)

def show_banner():
    """Displays the Netshark banner."""
    banner = pyfiglet.figlet_format("Netshark")
    print(Fore.CYAN + Style.BRIGHT + banner)
    print(Fore.WHITE + "    Network Traffic Anomaly Detector v1.0")
    print(Fore.RED + "    For Educational Use Only")
    print(Style.RESET_ALL + "="*60 + "\n")
